// ---
// title: ocr_pdf
// description: macOS Apple Vision(VNRecognizeTextRequest) 및 PDFKit 기반 고속 페이지별 OCR·TOC 추출 CLI
// authors: [coralstay]
// license: AGPL-3.0-only
// status: draft
// created_date: '2026-11-22'
// updated_date: '2026-12-14'
// ---
// [왜] 스캔·워터마크 PDF에서 코드 들여쓰기를 보존하며 네이티브 속도로 텍스트와 목차(TOC)를 추출하고,
//   알 수 없는 CLI 옵션 무시(POSIX.1-2024 위반), 미구현 모드 무음 폴백, Vision OCR·디스크 쓰기 오류 무음 삼킴을 차단한다.
//   참고: POSIX.1-2024 §12.2 Utility Syntax Guidelines (https://pubs.opengroup.org/onlinepubs/9799919799/basedefs/V1_chap12.html),
//   CLIG.dev (https://clig.dev/), 『굳코드 배드코드』 Ch.3·Ch.4(정직한 계약·Fail-Fast),
//   『Code Complete 2』 Ch.7(§7.4 루틴 <=65줄)·Ch.8(방어적 오류 처리).
// [동작] 입력: PDF 경로·출력 디렉터리·옵션(--start/--end/--mode/--scale/--force/--workers) → 처리:
//   POSIX 옵션 검증 후 PDFKit 렌더링 + Apple Vision OCR 병렬 실행 → 출력: toc.json/TOC.md 및 page_NNNN.ocr.txt 원자적 기록.
// [확인] swiftc -O 컴파일, cli-audit --strict, source-header lint --strict 및 pytest tests/pipeline/test_vision_ocr.py 통과.
// [한계] macOS PDFKit/Vision 프레임워크 전용이며 암호화된 PDF는 복호화 없이 텍스트를 추출할 수 없다.

import Foundation
import PDFKit
import Vision
import AppKit

let kProgramVersion = "0.1.0"
let kValidModes: Set<String> = ["auto", "ocr", "text", "both"]

struct Config {
    let pdfPath: String
    let outDir: String
    let startPage: Int
    let endPage: Int
    let mode: String
    let force: Bool
    let scale: CGFloat
    let concurrency: Int
}

struct ParseState {
    var startPage = 1
    var endPage = Int.max
    var mode = "auto"
    var force = false
    var scale: CGFloat = 2.5
    var workers = max(4, min(12, ProcessInfo.processInfo.activeProcessorCount))
    var positionals: [String] = []
}

struct TOCItem: Codable {
    let title: String
    let page: Int
    let level: Int
}

struct TextLine {
    let y: CGFloat
    let x: CGFloat
    let width: CGFloat
    let height: CGFloat
    let text: String
}

func printUsage(to stream: UnsafeMutablePointer<FILE>, program: String) {
    let name = URL(fileURLWithPath: program).lastPathComponent
    fputs("""
    Usage: \(name) [options] [--] <pdf_path> <out_dir> [start_page] [end_page]
    Options:
      -h, --help        Show this help message and exit
      -V, --version     Show program version and exit
      --start <N>       Start page (1-based, default: 1)
      --end <N>         End page (1-based, default: total pages)
      --mode <mode>     Extraction mode: 'auto' (default), 'ocr', 'text', 'both'
      --scale <float>   Rendering scale for OCR (default: 2.5)
      --force           Overwrite existing extracted page files
      --workers <N>     Parallel worker count (default: CPU cores)

    """, stream)
}

func usageError(_ message: String, program: String) -> Never {
    fputs("error: \(message)\n", stderr)
    printUsage(to: stderr, program: program)
    exit(2)
}

func applyValueOption(_ flag: String, value: String, state: inout ParseState, program: String) {
    switch flag {
    case "--start":
        guard let num = Int(value), num >= 1 else { usageError("Invalid --start value: \(value)", program: program) }
        state.startPage = num
    case "--end":
        guard let num = Int(value), num >= 1 else { usageError("Invalid --end value: \(value)", program: program) }
        state.endPage = num
    case "--mode":
        let lowered = value.lowercased()
        guard kValidModes.contains(lowered) else { usageError("Invalid --mode value: \(value)", program: program) }
        state.mode = lowered
    case "--scale":
        guard let val = Double(value), val > 0 else { usageError("Invalid --scale value: \(value)", program: program) }
        state.scale = CGFloat(val)
    case "--workers":
        guard let num = Int(value), num >= 1 else { usageError("Invalid --workers value: \(value)", program: program) }
        state.workers = num
    default:
        usageError("Unknown option: \(flag)", program: program)
    }
}

func finalizeConfig(from state: ParseState, program: String) -> Config {
    guard state.positionals.count >= 2, state.positionals.count <= 4 else {
        usageError("Expected <pdf_path> <out_dir> [start_page] [end_page]", program: program)
    }
    var startPage = state.startPage
    var endPage = state.endPage
    if state.positionals.count >= 3 {
        guard let num = Int(state.positionals[2]), num >= 1 else {
            usageError("Invalid positional start_page: \(state.positionals[2])", program: program)
        }
        startPage = num
    }
    if state.positionals.count == 4 {
        guard let num = Int(state.positionals[3]), num >= 1 else {
            usageError("Invalid positional end_page: \(state.positionals[3])", program: program)
        }
        endPage = num
    }
    return Config(
        pdfPath: state.positionals[0],
        outDir: state.positionals[1],
        startPage: startPage,
        endPage: endPage,
        mode: state.mode,
        force: state.force,
        scale: state.scale,
        concurrency: state.workers
    )
}

func parseArguments() -> Config {  // ---- 1
    let args = CommandLine.arguments
    let program = args.first ?? "ocr_pdf"
    var state = ParseState()
    var endOfOptions = false
    var i = 1
    while i < args.count {
        let arg = args[i]
        if !endOfOptions && (arg == "-h" || arg == "--help") {
            printUsage(to: stdout, program: program)
            exit(0)
        }
        if !endOfOptions && (arg == "-V" || arg == "--version") {
            let name = URL(fileURLWithPath: program).lastPathComponent
            print("\(name) \(kProgramVersion)")
            exit(0)
        }
        if !endOfOptions && arg == "--" {
            endOfOptions = true
            i += 1
            continue
        }
        if !endOfOptions && arg == "--force" {
            state.force = true
            i += 1
            continue
        }
        if !endOfOptions && ["--start", "--end", "--mode", "--scale", "--workers"].contains(arg) {
            guard i + 1 < args.count else { usageError("Option \(arg) requires a value", program: program) }
            applyValueOption(arg, value: args[i + 1], state: &state, program: program)
            i += 2
            continue
        }
        if !endOfOptions && arg.hasPrefix("-") && arg != "-" {
            usageError("Unknown option: \(arg)", program: program)
        }
        state.positionals.append(arg)
        i += 1
    }
    return finalizeConfig(from: state, program: program)
}

func resolveOutlinePage(node: PDFOutline, doc: PDFDocument) -> Int {
    if let dest = node.destination, let page = dest.page {
        return doc.index(for: page) + 1
    }
    if let action = node.action as? PDFActionGoTo, let page = action.destination.page {
        return doc.index(for: page) + 1
    }
    return 1
}

func collectTOCItems(node: PDFOutline, level: Int, doc: PDFDocument, items: inout [TOCItem]) {
    if let title = node.label, !title.trimmingCharacters(in: .whitespaces).isEmpty {
        items.append(TOCItem(title: title, page: resolveOutlinePage(node: node, doc: doc), level: level))
    }
    for childIndex in 0..<node.numberOfChildren {
        if let child = node.child(at: childIndex) {
            collectTOCItems(node: child, level: level + 1, doc: doc, items: &items)
        }
    }
}

func extractTOC(from doc: PDFDocument, outDir: String) throws {  // ---- 2
    guard let root = doc.outlineRoot else { return }
    var items: [TOCItem] = []
    for i in 0..<root.numberOfChildren {
        if let child = root.child(at: i) {
            collectTOCItems(node: child, level: 1, doc: doc, items: &items)
        }
    }
    guard !items.isEmpty else { return }

    let tocJsonURL = URL(fileURLWithPath: "\(outDir)/toc.json")
    let encoder = JSONEncoder()
    encoder.outputFormatting = .prettyPrinted
    let data = try encoder.encode(items)
    try data.write(to: tocJsonURL, options: .atomic)

    var md = "# 목차 (Table of Contents)\n\n"
    for item in items {
        let indent = String(repeating: "  ", count: max(0, item.level - 1))
        md += "\(indent)- **\(item.title)** (p. \(item.page))\n"
    }
    try md.write(toFile: "\(outDir)/TOC.md", atomically: true, encoding: .utf8)
    print("📑 PDF 목차(TOC) 추출 완료: \(items.count)개 항목 -> \(outDir)/TOC.md")
}

func renderPageToCGImage(_ page: PDFPage, scale: CGFloat) -> CGImage? {
    let rect = page.bounds(for: .mediaBox)
    let width = Int(rect.width * scale)
    let height = Int(rect.height * scale)
    guard width > 0, height > 0 else { return nil }

    let colorSpace = CGColorSpaceCreateDeviceRGB()
    guard let ctx = CGContext(
        data: nil,
        width: width,
        height: height,
        bitsPerComponent: 8,
        bytesPerRow: 0,
        space: colorSpace,
        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
    ) else { return nil }

    ctx.setFillColor(CGColor(red: 1, green: 1, blue: 1, alpha: 1))
    ctx.fill(CGRect(x: 0, y: 0, width: width, height: height))
    ctx.saveGState()
    ctx.scaleBy(x: scale, y: scale)
    page.draw(with: .mediaBox, to: ctx)
    ctx.restoreGState()
    return ctx.makeImage()
}

func recognizeTextLines(_ cgImage: CGImage) throws -> [TextLine] {
    var rawLines: [TextLine] = []
    var callbackError: Error? = nil
    let request = VNRecognizeTextRequest { req, error in
        if let error {
            callbackError = error
            return
        }
        guard let observations = req.results as? [VNRecognizedTextObservation] else { return }
        for obs in observations {
            guard let top = obs.topCandidates(1).first else { continue }
            let box = obs.boundingBox
            rawLines.append(TextLine(
                y: box.midY,
                x: box.minX,
                width: box.width,
                height: box.height,
                text: top.string
            ))
        }
    }
    request.recognitionLevel = .accurate
    request.recognitionLanguages = ["ko-KR", "en-US"]
    request.usesLanguageCorrection = false

    let handler = VNImageRequestHandler(cgImage: cgImage, options: [:])
    try handler.perform([request])
    if let callbackError {
        throw callbackError
    }
    return rawLines
}

func groupLinesIntoRows(_ sortedLines: [TextLine]) -> [[TextLine]] {
    var rows: [[TextLine]] = []
    var currentRow: [TextLine] = []
    var currentY: CGFloat? = nil
    for item in sortedLines {
        if let cy = currentY, abs(cy - item.y) <= 0.0075 {
            currentRow.append(item)
        } else {
            if !currentRow.isEmpty { rows.append(currentRow) }
            currentY = item.y
            currentRow = [item]
        }
    }
    if !currentRow.isEmpty { rows.append(currentRow) }
    return rows
}

func formatOCRRows(_ rows: [[TextLine]], leftMargin: CGFloat) -> String {
    var outputLines: [String] = []
    for row in rows {
        let indentOffset = row[0].x - leftMargin
        let indentSpaces = indentOffset > 0.015 ? min(24, max(2, Int(round(indentOffset / 0.012)) * 2)) : 0
        let prefix = String(repeating: " ", count: indentSpaces)
        outputLines.append(prefix + row.map { $0.text }.joined(separator: "    "))
    }
    return outputLines.joined(separator: "\n")
}

func ocrVisionPage(_ cgImage: CGImage) throws -> String {  // ---- 3
    var rawLines = try recognizeTextLines(cgImage)
    guard !rawLines.isEmpty else { return "" }
    let sortedX = rawLines.map { $0.x }.sorted()
    let leftMargin = sortedX[min(2, sortedX.count - 1)]
    rawLines.sort { a, b in
        if a.y != b.y { return a.y > b.y }
        return a.x < b.x
    }
    let rows = groupLinesIntoRows(rawLines).map { row in
        row.sorted { $0.x < $1.x }
    }
    return formatOCRRows(rows, leftMargin: leftMargin)
}

func extractNativePageText(_ page: PDFPage) -> String? {
    guard let raw = page.string?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else {
        return nil
    }
    return raw
}

func extractOcrPageText(_ page: PDFPage, scale: CGFloat) throws -> String? {
    guard let cgImg = renderPageToCGImage(page, scale: scale) else { return nil }
    return try ocrVisionPage(cgImg)
}

func extractPageText(_ page: PDFPage, config: Config) throws -> (String, String) {  // ---- 4
    switch config.mode {
    case "text":
        if let text = extractNativePageText(page) { return (text, "native_pdf_text") }
        return ("", "none")
    case "ocr":
        if let ocrText = try extractOcrPageText(page, scale: config.scale) {
            return (ocrText, "apple_vision_ocr")
        }
        return ("", "none")
    case "both":
        let native = extractNativePageText(page)
        let ocr = try extractOcrPageText(page, scale: config.scale) ?? ""
        if let native, !ocr.isEmpty {
            return ("[NATIVE PDF TEXT]\n\(native)\n\n[APPLE VISION OCR]\n\(ocr)", "both")
        }
        if let native { return (native, "native_pdf_text") }
        if !ocr.isEmpty { return (ocr, "apple_vision_ocr") }
        return ("", "none")
    default:
        if let native = extractNativePageText(page), native.count >= 80 {
            return (native, "native_pdf_text")
        }
        if let ocrText = try extractOcrPageText(page, scale: config.scale) {
            return (ocrText, "apple_vision_ocr")
        }
        return ("", "none")
    }
}

func processPages(doc: PDFDocument, pageIndices: [Int], config: Config) -> (skipped: Int, failures: Int) {  // ---- 5
    let lock = NSLock()
    var completed = 0
    var skipped = 0
    var failures = 0
    let total = pageIndices.count
    let semaphore = DispatchSemaphore(value: config.concurrency)
    let group = DispatchGroup()
    let queue = DispatchQueue(label: "ocr.processing", attributes: .concurrent)

    for pageNum in pageIndices {
        let outFile = String(format: "%@/page_%04d.ocr.txt", config.outDir, pageNum)
        if !config.force && FileManager.default.fileExists(atPath: outFile) {
            lock.lock(); completed += 1; skipped += 1; lock.unlock()
            continue
        }
        semaphore.wait()
        group.enter()
        queue.async {
            defer { semaphore.signal(); group.leave() }
            autoreleasepool {
                lock.lock()
                let pageObj = doc.page(at: pageNum - 1)
                lock.unlock()
                guard let page = pageObj else { return }

                do {
                    let (extractedText, engineUsed) = try extractPageText(page, config: config)
                    let header = "=== PAGE \(pageNum) [engine: \(engineUsed) | chars: \(extractedText.count)] ===\n"
                    let fullContent = header + extractedText + "\n"
                    try fullContent.write(toFile: outFile, atomically: true, encoding: .utf8)
                } catch {
                    fputs("[-] Failed to process page \(pageNum) (\(outFile)): \(error.localizedDescription)\n", stderr)
                    lock.lock(); failures += 1; lock.unlock()
                    return
                }
                lock.lock()
                completed += 1
                if completed % 25 == 0 || completed == total {
                    let pct = (completed * 100) / total
                    print("   ⏳ [\(pct)%] \(completed)/\(total) pages processed (saved to \(config.outDir))")
                    fflush(stdout)
                }
                lock.unlock()
            }
        }
    }
    group.wait()
    return (skipped, failures)
}

func runMain() {
    let config = parseArguments()
    let pdfURL = URL(fileURLWithPath: config.pdfPath)
    guard let doc = PDFDocument(url: pdfURL) else {
        fputs("[-] Failed to open PDF document: \(config.pdfPath)\n", stderr)
        exit(1)
    }
    let totalPages = doc.pageCount
    guard totalPages > 0 else {
        fputs("[-] PDF document contains 0 pages: \(config.pdfPath)\n", stderr)
        exit(1)
    }
    let actualStart = max(1, min(totalPages, config.startPage))
    let actualEnd = max(actualStart, min(totalPages, config.endPage))
    let pageIndices = Array(actualStart...actualEnd)

    do {
        try FileManager.default.createDirectory(atPath: config.outDir, withIntermediateDirectories: true)
    } catch {
        fputs("[-] Failed to create output directory \(config.outDir): \(error.localizedDescription)\n", stderr)
        exit(1)
    }

    print("""
    📖 PDF: \(config.pdfPath)
       Total: \(totalPages) pages | Range: \(actualStart)...\(actualEnd) (\(pageIndices.count) pages)
       Mode: \(config.mode) | Scale: \(config.scale)x | Workers: \(config.concurrency)
    """)
    fflush(stdout)

    do {
        try extractTOC(from: doc, outDir: config.outDir)
    } catch {
        fputs("[-] Failed to write TOC files in \(config.outDir): \(error.localizedDescription)\n", stderr)
        exit(1)
    }

    let (skipped, failures) = processPages(doc: doc, pageIndices: pageIndices, config: config)
    if failures > 0 {
        fputs("[-] Failed to process \(failures) OCR page(s) in \(config.outDir)\n", stderr)
        exit(1)
    }
    print("""
    ✅ OCR 완료!
       총 대상: \(pageIndices.count)페이지 (신규 처리: \(pageIndices.count - skipped), 기존 보존: \(skipped))
       결과 디렉토리: \(config.outDir)
    """)
}

runMain()

// ======== 노트 ========
// 1 POSIX.1-2024 옵션 파싱
//   설명: -h/--help·-V/--version을 stdout에 출력하고 exit 0, 미지원 옵션·인자 오류는 stderr 출력 후 exit 2로 종료하며 `--` 이후 위치 인자를 허용한다.
//   관련: POSIX.1-2024 §12.2 (https://pubs.opengroup.org/onlinepubs/9799919799/basedefs/V1_chap12.html), CLIG.dev (https://clig.dev/)
// 2 TOC 원자적 기록 및 오류 전파
//   설명: toc.json에 .atomic 쓰기를 적용하고 try? 무음 삼킴을 제거해 디스크 쓰기 실패 시 즉시 비-0으로 실패한다.
//   관련: 『Code Complete 2』 Ch.8(방어적 오류 처리)
// 3 공간 OCR 분해 (<=65줄), 엄격한 약한 순서 정렬 및 Vision 오류 전파
//   설명: 텍스트 인식(recognizeTextLines)·행 그룹화(groupLinesIntoRows)·들여쓰기 포매팅(formatOCRRows)을 분리하고, 비추이 비교자 대신 (y 내림차순, x 오름차순) 1차 정렬 후 행 내부 x 오름차순 2차 정렬을 적용하며, handler.perform 및 콜백 오류를 try로 상위에 전파한다.
//   관련: 『Code Complete 2』 Ch.7·Ch.8, 『굳코드 배드코드』 Ch.4(Fail-Fast)
// 4 추출 모드 명시 분기(text·ocr·both·auto)
//   설명: --mode both를 auto로 무음 폴백하지 않고 네이티브 PDF 텍스트와 Apple Vision OCR 결과를 함께 결합해 정직한 CLI 계약을 유지한다.
//   관련: 『굳코드 배드코드』 Ch.3(정직한 계약), CLIG.dev (https://clig.dev/)
// 5 병렬 페이지 처리·쓰기 오류 집계
//   설명: 워커 스레드 내 Vision OCR 또는 파일 쓰기 실패를 stderr에 보고하고 failures 카운트로 집계해 1건이라도 실패하면 비-0 종료한다.
//   관련: 『Code Complete 2』 Ch.8(방어적 오류 처리)

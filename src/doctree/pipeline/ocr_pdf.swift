import Foundation
import PDFKit
import Vision
import AppKit

// MARK: - CommandLine Options
// Usage: ocr_pdf <pdf_path> <out_dir> [start_page] [end_page] [--mode auto|ocr|text] [--force] [--scale 2.5]

struct Config {
    let pdfPath: String
    let outDir: String
    let startPage: Int
    let endPage: Int
    let mode: String      // "auto", "ocr", "text"
    let force: Bool
    let scale: CGFloat
    let concurrency: Int
}

func parseArguments() -> Config? {
    let args = CommandLine.arguments
    guard args.count >= 3 else {
        fputs("""
        Usage: \(args[0]) <pdf_path> <out_dir> [options]
        Options:
          --start <N>       Start page (1-based, default: 1)
          --end <N>         End page (1-based, default: total pages)
          --mode <mode>     Extraction mode: 'auto' (default), 'ocr', 'text'
          --scale <float>   Rendering scale for OCR (default: 2.5)
          --force           Overwrite existing extracted page files
          --workers <N>     Parallel worker count (default: CPU cores)

        """, stderr)
        return nil
    }

    let pdfPath = args[1]
    let outDir = args[2]

    var startPage = 1
    var endPage = Int.max
    var mode = "auto"
    var force = false
    var scale: CGFloat = 2.5
    var workers = max(4, min(12, ProcessInfo.processInfo.activeProcessorCount))

    var i = 3
    while i < args.count {
        let arg = args[i]
        if arg == "--start" && i + 1 < args.count {
            startPage = max(1, Int(args[i + 1]) ?? 1)
            i += 2
        } else if arg == "--end" && i + 1 < args.count {
            endPage = max(1, Int(args[i + 1]) ?? Int.max)
            i += 2
        } else if arg == "--mode" && i + 1 < args.count {
            mode = args[i + 1].lowercased()
            i += 2
        } else if arg == "--scale" && i + 1 < args.count {
            if let val = Double(args[i + 1]) { scale = CGFloat(val) }
            i += 2
        } else if arg == "--workers" && i + 1 < args.count {
            workers = max(1, Int(args[i + 1]) ?? workers)
            i += 2
        } else if arg == "--force" {
            force = true
            i += 1
        } else if let num = Int(arg) {
            // Positional compatibility: [start_page] [end_page]
            if startPage == 1 && i == 3 {
                startPage = max(1, num)
            } else if endPage == Int.max && i == 4 {
                endPage = max(1, num)
            }
            i += 1
        } else {
            i += 1
        }
    }

    return Config(
        pdfPath: pdfPath,
        outDir: outDir,
        startPage: startPage,
        endPage: endPage,
        mode: mode,
        force: force,
        scale: scale,
        concurrency: workers
    )
}

guard let config = parseArguments() else { exit(1) }

let pdfURL = URL(fileURLWithPath: config.pdfPath)
guard let doc = PDFDocument(url: pdfURL) else {
    fputs("[-] Failed to open PDF document: \(config.pdfPath)\n", stderr)
    exit(1)
}

let totalPages = doc.pageCount
let actualStart = max(1, min(totalPages, config.startPage))
let actualEnd = max(actualStart, min(totalPages, config.endPage))
let pageIndices = Array(actualStart...actualEnd)

try FileManager.default.createDirectory(atPath: config.outDir, withIntermediateDirectories: true)

print("""
📖 PDF: \(config.pdfPath)
   Total: \(totalPages) pages | Range: \(actualStart)...\(actualEnd) (\(pageIndices.count) pages)
   Mode: \(config.mode) | Scale: \(config.scale)x | Workers: \(config.concurrency)
""")
fflush(stdout)

// MARK: - Table of Contents (Outline) Extraction
func extractTOC(from doc: PDFDocument, outDir: String) {
    guard let root = doc.outlineRoot else { return }

    struct TOCItem: Codable {
        let title: String
        let page: Int
        let level: Int
    }

    var items: [TOCItem] = []

    func traverse(node: PDFOutline, level: Int) {
        if let title = node.label, !title.trimmingCharacters(in: .whitespaces).isEmpty {
            var pageIndex = 1
            if let dest = node.destination, let page = dest.page {
                pageIndex = doc.index(for: page) + 1
            } else if let action = node.action as? PDFActionGoTo, let page = action.destination.page {
                pageIndex = doc.index(for: page) + 1
            }
            items.append(TOCItem(title: title, page: pageIndex, level: level))
        }
        for childIndex in 0..<node.numberOfChildren {
            if let child = node.child(at: childIndex) {
                traverse(node: child, level: level + 1)
            }
        }
    }

    for i in 0..<root.numberOfChildren {
        if let child = root.child(at: i) {
            traverse(node: child, level: 1)
        }
    }

    if !items.isEmpty {
        let tocJsonURL = URL(fileURLWithPath: "\(outDir)/toc.json")
        let encoder = JSONEncoder()
        encoder.outputFormatting = .prettyPrinted
        if let data = try? encoder.encode(items) {
            try? data.write(to: tocJsonURL)
        }

        var md = "# 목차 (Table of Contents)\n\n"
        for item in items {
            let indent = String(repeating: "  ", count: max(0, item.level - 1))
            md += "\(indent)- **\(item.title)** (p. \(item.page))\n"
        }
        try? md.write(toFile: "\(outDir)/TOC.md", atomically: true, encoding: .utf8)
        print("📑 PDF 목차(TOC) 추출 완료: \(items.count)개 항목 -> \(outDir)/TOC.md")
    }
}

extractTOC(from: doc, outDir: config.outDir)

// MARK: - Image Rendering for Vision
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

// MARK: - Advanced Spatial OCR with Indentation & Code Preservation
struct TextLine {
    let y: CGFloat      // vertical position (0..1, normalized, bottom-to-top in Vision)
    let x: CGFloat      // horizontal start position (0..1)
    let width: CGFloat
    let height: CGFloat
    let text: String
}

func ocrVisionPage(_ cgImage: CGImage) -> String {
    var rawLines: [TextLine] = []

    let request = VNRecognizeTextRequest { req, _ in
        guard let observations = req.results as? [VNRecognizedTextObservation] else { return }
        for obs in observations {
            if let top = obs.topCandidates(1).first {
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
    }

    request.recognitionLevel = .accurate
    request.recognitionLanguages = ["ko-KR", "en-US"]
    request.usesLanguageCorrection = false // Code keywords and syntax preserve

    let handler = VNImageRequestHandler(cgImage: cgImage, options: [:])
    try? handler.perform([request])

    guard !rawLines.isEmpty else { return "" }

    // Estimate base left margin
    let sortedX = rawLines.map { $0.x }.sorted()
    let leftMargin = sortedX[min(2, sortedX.count - 1)]

    // Sort top-down (Vision y is 0 at bottom, 1 at top -> descending Y)
    // Group lines that share approximately the same Y
    rawLines.sort { a, b in
        if abs(a.y - b.y) > 0.0075 {
            return a.y > b.y
        }
        return a.x < b.x
    }

    var rows: [[TextLine]] = []
    var currentRow: [TextLine] = []
    var currentY: CGFloat? = nil

    for item in rawLines {
        if let cy = currentY, abs(cy - item.y) <= 0.0075 {
            currentRow.append(item)
        } else {
            if !currentRow.isEmpty {
                rows.append(currentRow)
            }
            currentY = item.y
            currentRow = [item]
        }
    }
    if !currentRow.isEmpty {
        rows.append(currentRow)
    }

    // Render rows into formatted text, calculating indentation
    var outputLines: [String] = []

    for row in rows {
        let firstItem = row[0]
        let indentOffset = firstItem.x - leftMargin

        // Indent estimation: approx 0.018 per 4 spaces
        var indentSpaces = 0
        if indentOffset > 0.015 {
            indentSpaces = min(24, max(2, Int(round(indentOffset / 0.012)) * 2))
        }

        let prefix = String(repeating: " ", count: indentSpaces)
        let rowText = row.map { $0.text }.joined(separator: "    ")
        outputLines.append(prefix + rowText)
    }

    return outputLines.joined(separator: "\n")
}

// MARK: - Native Vector Text Extraction
func extractNativePageText(_ page: PDFPage) -> String? {
    guard let raw = page.string?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else {
        return nil
    }
    return raw
}

// MARK: - Processing Loop with Workers
let lock = NSLock()
var completed = 0
var skipped = 0
let total = pageIndices.count
let semaphore = DispatchSemaphore(value: config.concurrency)
let group = DispatchGroup()
let queue = DispatchQueue(label: "ocr.processing", attributes: .concurrent)

for pageNum in pageIndices {
    let outFile = String(format: "%@/page_%04d.ocr.txt", config.outDir, pageNum)

    if !config.force && FileManager.default.fileExists(atPath: outFile) {
        lock.lock()
        completed += 1
        skipped += 1
        lock.unlock()
        continue
    }

    semaphore.wait()
    group.enter()

    queue.async {
        defer {
            semaphore.signal()
            group.leave()
        }

        autoreleasepool {
            lock.lock()
            let pageObj = doc.page(at: pageNum - 1)
            lock.unlock()

            guard let page = pageObj else { return }

            var extractedText = ""
            var engineUsed = "none"

            if config.mode == "text" {
                if let text = extractNativePageText(page) {
                    extractedText = text
                    engineUsed = "native_pdf_text"
                }
            } else if config.mode == "ocr" {
                if let cgImg = renderPageToCGImage(page, scale: config.scale) {
                    extractedText = ocrVisionPage(cgImg)
                    engineUsed = "apple_vision_ocr"
                }
            } else { // "auto"
                if let native = extractNativePageText(page), native.count >= 80 {
                    extractedText = native
                    engineUsed = "native_pdf_text"
                } else if let cgImg = renderPageToCGImage(page, scale: config.scale) {
                    extractedText = ocrVisionPage(cgImg)
                    engineUsed = "apple_vision_ocr"
                }
            }

            let header = "=== PAGE \(pageNum) [engine: \(engineUsed) | chars: \(extractedText.count)] ===\n"
            let fullContent = header + extractedText + "\n"
            try? fullContent.write(toFile: outFile, atomically: true, encoding: .utf8)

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

print("""
✅ OCR 완료!
   총 대상: \(total)페이지 (신규 처리: \(total - skipped), 기존 보존: \(skipped))
   결과 디렉토리: \(config.outDir)
""")

# ---
# title: pipeline/__init__
# description: doctree Stage 1~3 공통 문서-코드 파이프라인 공개 API 지연 로더
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-22'
# updated_date: '2026-12-12'
# ---
# [왜] pipeline 패키지의 모든 하위 모듈 공개 API(이관된 pdf_page_ingestor·분리된 규칙/VLM 모듈 포함)를
#   PEP 562 지연 로딩 파사드로 일관되게 노출한다.
#   참고: 『오브젝트』 Ch.6(퍼블릭 인터페이스 일관성), PEP 562(https://peps.python.org/pep-0562/).
# [동작] 입력: 패키지 속성명 → 처리: _EXPORTS 매핑을 통해 소유 하위 모듈만 지연 import → 출력: 공개 심볼 객체.
# [확인] tests/runtime_env/test_workspace_settings.py 파사드 완전성·소유권 검증 통과.
# [한계] 하위 모듈의 비공개(`_`) 심볼은 파사드에서 노출하지 않는다.
"""pipeline 도메인: macOS Vision OCR 추출, 2-Stage VLM 정제, PDF 파싱, IR 변환 및 검증 규칙 엔진."""
from __future__ import annotations

from types import MappingProxyType

from doctree.runtime_env.lazy_loader import resolve_lazy_attribute

_EXPORTS = MappingProxyType(  # ---- 1
    {
        "BookParseResult": "book_structurer",
        "ContentInclusionReport": "book_structurer",
        "ParagraphUnit": "book_structurer",
        "build_book_content_data": "book_structurer",
        "format_unit_as_item": "book_structurer",
        "parse_pages_into_units": "book_structurer",
        "slug_from_title": "book_structurer",
        "verify_content_inclusion": "book_structurer",
        "PYTHON_LANGS": "code_syntax_validator",
        "code_parses_python": "code_syntax_validator",
        "diagnose_python_block": "code_syntax_validator",
        "homoglyph_norm": "code_syntax_validator",
        "strip_repl_prompts": "code_syntax_validator",
        "validate_code_syntax": "code_syntax_validator",
        "verify_python_static_semantics": "code_syntax_validator",
        "diagnose_formula_syntax": "formula_validator",
        "extract_page_figure_captions": "formula_validator",
        "figure_schema_ok": "formula_validator",
        "formula_syntax_ok": "formula_validator",
        "parse_figure_fields": "formula_validator",
        "FORBIDDEN_TRANSLATION_RE": "lexical_diff",
        "LexicalDiffReport": "lexical_diff",
        "markdown_to_plain_vlm_text": "lexical_diff",
        "sanitize_stage1b_plain_text": "lexical_diff",
        "verify_lexical_preservation": "lexical_diff",
        "MINIMAL_PNG_BYTES": "pdf_page_ingestor",
        "ContentParseResult": "pdf_page_ingestor",
        "PageVerificationRecord": "pdf_page_ingestor",
        "RawPdfPage": "pdf_page_ingestor",
        "build_dot_diagram": "pdf_page_ingestor",
        "extract_raw_pdf_pages": "pdf_page_ingestor",
        "parse_pdf_to_content_data": "pdf_page_ingestor",
        "render_dot_to_svg": "pdf_page_ingestor",
        "tokenize_content": "pdf_page_ingestor",
        "verify_code_and_dot_blocks": "pdf_page_ingestor",
        "verify_content_data": "pdf_page_ingestor",
        "verify_single_page": "pdf_page_ingestor",
        "compute_reading_order_metrics": "reading_order_metrics",
        "deplot_rnss": "reading_order_metrics",
        "edit_distance": "reading_order_metrics",
        "extract_anchors": "reading_order_metrics",
        "has_repetition_loop": "reading_order_metrics",
        "norm_compact": "reading_order_metrics",
        "normalize_compact": "reading_order_metrics",
        "select_stratified_anchors": "reading_order_metrics",
        "similarity": "reading_order_metrics",
        "IRMigrationReport": "section_ir",
        "NON_DATA_TXT_NAMES": "section_ir",
        "discover_data_files": "section_ir",
        "discover_ir_book_dirs": "section_ir",
        "format_items_txt": "section_ir",
        "load_book_items": "section_ir",
        "load_raw_items": "section_ir",
        "migrate_data_directory": "section_ir",
        "migrate_legacy_module": "section_ir",
        "parse_item_filename": "section_ir",
        "parse_items_txt": "section_ir",
        "ConsultReason": "two_stage_vlm",
        "EscalationRecord": "two_stage_vlm",
        "ParagraphContext": "two_stage_vlm",
        "ParagraphSpanMeta": "two_stage_vlm",
        "TwoStageBookResult": "two_stage_vlm",
        "TwoStagePageOptions": "two_stage_vlm",
        "TwoStagePageResult": "two_stage_vlm",
        "VisualConsultTrigger": "two_stage_vlm",
        "classify_stage2_failure_for_escalation": "two_stage_vlm",
        "detect_visual_consult_triggers": "two_stage_vlm",
        "run_two_stage_book": "two_stage_vlm",
        "run_two_stage_page": "two_stage_vlm",
        "verify_stage1b_perception": "two_stage_vlm",
        "RULE_KO": "verify_rules",
        "RULE_NAMES": "verify_rules",
        "AutoPageVerdict": "verify_rules",
        "IRValidationIssue": "verify_rules",
        "PageVerifyOptions": "verify_rules",
        "ParsedPageParts": "verify_rules",
        "RuleId": "verify_rules",
        "UnitTest": "verify_rules",
        "auto_verify_page": "verify_rules",
        "split_page_parts": "verify_rules",
        "validate_ir_items": "verify_rules",
        "validate_project_ir_dirs": "verify_rules",
        "DEFAULT_OCR_SCALE": "vision_ocr",
        "OCR_SWIFT_FILENAME": "vision_ocr",
        "RUNNING_HEADER_RE": "vision_ocr",
        "WATERMARK_RE": "vision_ocr",
        "OcrBookStatus": "vision_ocr",
        "OcrRunOptions": "vision_ocr",
        "OcrRunResult": "vision_ocr",
        "OcrSearchHit": "vision_ocr",
        "OcrSearchOptions": "vision_ocr",
        "build_ocr_binary": "vision_ocr",
        "clean_ocr_text": "vision_ocr",
        "default_ocr_cache_dir": "vision_ocr",
        "export_ocr_markdown": "vision_ocr",
        "format_ocr_status_report": "vision_ocr",
        "get_ocr_status": "vision_ocr",
        "is_running_header_or_footer": "vision_ocr",
        "ocr_output_dir": "vision_ocr",
        "resolve_book_pdf": "vision_ocr",
        "resolve_ocr_text_path": "vision_ocr",
        "resolve_page_files": "vision_ocr",
        "run_vision_ocr": "vision_ocr",
        "search_ocr_text": "vision_ocr",
        "strip_code_line_numbers": "vision_ocr",
        "GeminiVlmClient": "vlm_client",
        "VlmCallResult": "vlm_client",
        "VlmClient": "vlm_client",
        "CLASSIFY_PROMPT": "vlm_prompts",
        "ELEMENT_NAMES": "vlm_prompts",
        "FIG_LITERAL_FIELD_RE": "vlm_prompts",
        "FIG_SKIP_FIELD_RE": "vlm_prompts",
        "HINT_STYLES": "vlm_prompts",
        "HINT_SUFFIX": "vlm_prompts",
        "HINT_SUFFIX_NEUTRAL": "vlm_prompts",
        "LATEX_CMD_RE": "vlm_prompts",
        "SELF_CORRECT_PROMPT": "vlm_prompts",
        "STAGE1B_ESCALATION_PROMPT": "vlm_prompts",
        "STAGE1B_SELF_CORRECT_PROMPT": "vlm_prompts",
        "STAGE1B_TRANSCRIBE_PROMPT": "vlm_prompts",
        "STAGE2_SELF_CORRECT_PROMPT": "vlm_prompts",
        "STAGE2_STRUCTURE_TEXT_PROMPT": "vlm_prompts",
        "STAGE2_VISUAL_SUPPLEMENT_NOTE": "vlm_prompts",
        "TRANSCRIBE_PROMPT": "vlm_prompts",
        "TRANSLATION_FIRST_LINE_RE": "vlm_prompts",
        "VERIFY_PROMPT": "vlm_prompts",
        "Disagreement": "vlm_prompts",
        "detect_optical_confusion": "vlm_prompts",
        "extract_disagreements": "vlm_prompts",
        "format_disagreements": "vlm_prompts",
        "parse_elements": "vlm_prompts",
        "strip_outer_fence": "vlm_prompts",
    }
)

__all__ = list(_EXPORTS)


def __getattr__(name: str):
    return resolve_lazy_attribute(__name__, globals(), _EXPORTS, name)


def __dir__() -> list[str]:
    return sorted({*globals(), *__all__})


# ======== 노트 ========
# 1 지연 로딩 수출표
#   설명: 12개 하위 모듈의 모든 공개 심볼을 PEP 562 지연 로딩으로 노출한다.
#   관련: src/doctree/runtime_env/lazy_loader.py (resolve_lazy_attribute)

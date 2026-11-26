# ---
# title: pipeline/__init__
# description: doctree Stage 1~3 공통 문서-코드 파이프라인 공개 API 지연 로더
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-22'
# updated_date: '2026-11-22'
# ---
"""pipeline 도메인: macOS Vision OCR 추출, 2-Stage VLM 정제, IR 변환 및 검증 규칙 엔진."""
from __future__ import annotations

from types import MappingProxyType

from doctree.runtime_env.workspace_settings import resolve_lazy_attribute

_EXPORTS = MappingProxyType(
    {
        "BookParseResult": "book_structurer",
        "ContentInclusionReport": "book_structurer",
        "ParagraphUnit": "book_structurer",
        "build_book_content_data": "book_structurer",
        "format_unit_as_item": "book_structurer",
        "parse_pages_into_units": "book_structurer",
        "slug_from_title": "book_structurer",
        "verify_content_inclusion": "book_structurer",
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
        "IRMigrationReport": "section_ir",
        "NON_DATA_TXT_NAMES": "section_ir",
        "discover_data_files": "section_ir",
        "format_items_txt": "section_ir",
        "load_book_items": "section_ir",
        "load_raw_items": "section_ir",
        "migrate_data_directory": "section_ir",
        "migrate_legacy_module": "section_ir",
        "parse_item_filename": "section_ir",
        "parse_items_txt": "section_ir",
        "RULE_KO": "verify_rules",
        "RULE_NAMES": "verify_rules",
        "AutoPageVerdict": "verify_rules",
        "IRValidationIssue": "verify_rules",
        "PageVerifyOptions": "verify_rules",
        "ParsedPageParts": "verify_rules",
        "UnitTest": "verify_rules",
        "auto_verify_page": "verify_rules",
        "code_parses_python": "verify_rules",
        "compute_reading_order_metrics": "verify_rules",
        "deplot_rnss": "verify_rules",
        "diagnose_formula_syntax": "verify_rules",
        "diagnose_python_block": "verify_rules",
        "edit_distance": "verify_rules",
        "extract_anchors": "verify_rules",
        "extract_page_figure_captions": "verify_rules",
        "figure_schema_ok": "verify_rules",
        "formula_syntax_ok": "verify_rules",
        "has_repetition_loop": "verify_rules",
        "norm_compact": "verify_rules",
        "parse_figure_fields": "verify_rules",
        "select_stratified_anchors": "verify_rules",
        "similarity": "verify_rules",
        "split_page_parts": "verify_rules",
        "validate_code_syntax": "verify_rules",
        "validate_ir_items": "verify_rules",
        "verify_python_static_semantics": "verify_rules",
        "CLASSIFY_PROMPT": "vlm_prompts",
        "ELEMENT_NAMES": "vlm_prompts",
        "HINT_STYLES": "vlm_prompts",
        "HINT_SUFFIX": "vlm_prompts",
        "HINT_SUFFIX_NEUTRAL": "vlm_prompts",
        "SELF_CORRECT_PROMPT": "vlm_prompts",
        "STAGE1B_ESCALATION_PROMPT": "vlm_prompts",
        "STAGE1B_SELF_CORRECT_PROMPT": "vlm_prompts",
        "STAGE1B_TRANSCRIBE_PROMPT": "vlm_prompts",
        "STAGE2_SELF_CORRECT_PROMPT": "vlm_prompts",
        "STAGE2_STRUCTURE_TEXT_PROMPT": "vlm_prompts",
        "STAGE2_VISUAL_SUPPLEMENT_NOTE": "vlm_prompts",
        "TRANSCRIBE_PROMPT": "vlm_prompts",
        "VERIFY_PROMPT": "vlm_prompts",
        "Disagreement": "vlm_prompts",
        "detect_optical_confusion": "vlm_prompts",
        "extract_disagreements": "vlm_prompts",
        "format_disagreements": "vlm_prompts",
        "parse_elements": "vlm_prompts",
        "strip_outer_fence": "vlm_prompts",
        "GeminiVlmClient": "two_stage_vlm",
        "EscalationRecord": "two_stage_vlm",
        "LexicalDiffReport": "two_stage_vlm",
        "TwoStageBookResult": "two_stage_vlm",
        "TwoStagePageOptions": "two_stage_vlm",
        "TwoStagePageResult": "two_stage_vlm",
        "VisualConsultTrigger": "two_stage_vlm",
        "VlmCallResult": "two_stage_vlm",
        "VlmClient": "two_stage_vlm",
        "classify_stage2_failure_for_escalation": "two_stage_vlm",
        "detect_visual_consult_triggers": "two_stage_vlm",
        "markdown_to_plain_vlm_text": "two_stage_vlm",
        "run_two_stage_book": "two_stage_vlm",
        "run_two_stage_page": "two_stage_vlm",
        "sanitize_stage1b_plain_text": "two_stage_vlm",
        "verify_lexical_preservation": "two_stage_vlm",
        "verify_stage1b_perception": "two_stage_vlm",
        "get_ocr_status": "vision_ocr",
        "is_running_header_or_footer": "vision_ocr",
        "ocr_output_dir": "vision_ocr",
        "resolve_book_pdf": "vision_ocr",
        "resolve_ocr_text_path": "vision_ocr",
        "resolve_page_files": "vision_ocr",
        "run_vision_ocr": "vision_ocr",
        "search_ocr_text": "vision_ocr",
        "strip_code_line_numbers": "vision_ocr",
    }
)

__all__ = list(_EXPORTS)


def __getattr__(name: str):
    return resolve_lazy_attribute(__name__, globals(), _EXPORTS, name)


def __dir__() -> list[str]:
    return sorted({*globals(), *__all__})

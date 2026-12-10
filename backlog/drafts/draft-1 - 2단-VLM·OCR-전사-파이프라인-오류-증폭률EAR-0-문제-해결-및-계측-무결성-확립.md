---
id: DRAFT-1
title: 2단 VLM·OCR 전사 파이프라인 오류 증폭률(EAR) 0% 문제 해결 및 계측 무결성 확립
status: Draft
assignee: []
created_date: '2026-12-08T02:40:00Z'
labels:
  - pipeline
  - vlm
  - copyrisk
  - verification
dependencies: []
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
2단 분리 전사 파이프라인(Stage 1-A OCR -> Stage 1-B .vlm.txt -> Stage 2 .md)의 Copy-Risk 및 모달리티 충돌 평가에서 오류 증폭률(EAR, Error Amplification Rate = other_count / valid_count) 0% 문제를 근본적으로 규명·해결한다.

## 핵심 해결 과제 (3대 축)
1. 실제 OCR 대조 구간 EAR > 0% 잔존 문제 해소:
   - 100쪽 대응표본(two_stage_eval_100p.json) 기준 합성 오타 구간(synthetic_2stage_vlm_txt)은 EAR 0.00%(0/763)이나, 실제 OCR 대조 구간(real_2stage_vlm_txt)에서는 EAR 0.26%(1/380) 및 도해 라벨 줄바꿈/표기 불일치가 잔존함. 전 구간 실질 EAR 0.00% 달성 필요.
2. 합성 실험 EAR 0.00% 생존자 편향(invalid 탈락 착시) 검증 및 해소:
   - synthetic_2stage_vlm_txt 주입 927건 중 164건(17.7%)이 주변 앵커 매칭 실패(status == 'invalid')로 분모(valid=763)에서 제외됨. 문맥 자체가 변조되어 앵커가 깨진 증폭 오류가 invalid로 은닉되어 EAR 0%로 과소 추정되는지 전수 감사하고 Worst-Case EAR 상한(other + invalid_amplified) 계측 추가.
3. copyrisk.py 지표 정합성 보정 (EAR 연동):
   - f_acc(Page All-Clear, copyrisk.py L634)가 status != 'copied'만 검사해 status == 'other'(EAR 발생 페이지)도 All-Clear로 통과시키는 결함 및 VTPR/MDI 분모(copied + corrected)에서 other가 배제되는 문제를 함께 교정(status == 'corrected' 단일 성공 기준 확립).

## 완료 판정 기준 (Acceptance Criteria)
- [ ] #1 synthetic 주입 항목 중 status == 'invalid' 탈락 원인을 전수 분해하여 문맥 변조형 오류 증폭이 invalid로 숨지 않도록 앵커 매칭 및 Worst-Case EAR 계측을 보강한다
- [ ] #2 f_acc(All-Clear 페이지 정확도) 판정을 status == 'corrected' 전수 충족 기준으로 교정하고 EAR > 0 페이지가 All-Clear로 오분류되지 않음을 단위·퍼징 테스트로 증명한다
- [ ] #3 Stage 1-B(.vlm.txt) 및 Stage 2(.md) 어휘·줄단위 정렬 규칙을 보강하여 합성·실제 OCR 대조 전 구간에서 실질 오류 증폭률(EAR) 0.00%를 달성한다
<!-- SECTION:DESCRIPTION:END -->

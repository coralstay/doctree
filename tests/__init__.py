# ---
# title: tests/__init__
# description: 테스트 패키지 초기화
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-06'
# updated_date: '2026-12-12'
# ---
# [왜] tests 루트를 파이썬 패키지로 인식시켜 unittest/pytest 모듈 탐색 일관성을 보장한다.
# [동작] 테스트 실행 시 패키지 경계만 정의하며 실행 로직을 두지 않는다.
# [확인] python3 -B -m unittest discover -s tests 통과.
# [한계] 패키지 마커 전용 파일이다.
"""Test package initialization"""

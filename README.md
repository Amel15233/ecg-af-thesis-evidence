# 단일유도 ECG 심방세동 선별 AI 결과 보류 연구

김도연 박사학위논문의 심사용 집계 자료와 사전등록 근거이다. `SHA256SUMS.txt`에는 이 저장소에 올린 근거 파일의 체크섬을 기록했다.

| 논문 항목 | 열람할 자료 |
|---|---|
| CinC 2017 T2882 내부 평가와 H1·H2 | [연구 결과 요약](RESULTS.md), [E0 판정기 지표](07_T2882_review_evidence/E0_classifier_T_by_system.csv), [사전 지정 H1 검정](07_T2882_review_evidence/H1_A0_tests_T.csv), [E1 정책별 집계](07_T2882_review_evidence/E1_A0_policy_T_all_combos.csv) |
| Q 기여도 민감도 분석 | [짝 차이 집계](02_Q_contribution/Q_increment_paired.csv) |
| SPH·CODE-15% 재인증과 C 구성의 영향 | [재인증 지표](03_D7_external/M3_T_metrics.csv), [환자당 한 건 보정 비교](04_patient_C_sensitivity/SUMMARY.csv) |
| MIMIC-IV-ECG H3a | [동일 M3의 원천·표적 문턱 비교](05_MIMIC_IV_ECG/README.md) |
| MIMIC-IV-ECG 외부 H2 | [동결 계획과 신규 환자 평가](09_MIMIC_external_H2/README.md) |
| E3·E5·E10c | [잡음 짝 차이](06_T2882_E3_E5_E10c/E3/E3_M3_minus_M2_by_condition_EXPLORATORY.csv), [Q 수용성 AUROC](06_T2882_E3_E5_E10c/E5/E5_Q_acceptability_AUROC.csv), [무결성 검사](06_T2882_E3_E5_E10c/E10c/E10c_checks.csv) |
| T2882 E10a·E10b | [조건별 CSV와 검산 노트북](08_T2882_E10a_E10b/README.md), [분석 편차 기록](07_T2882_review_evidence/protocol_deviations.jsonl) |

외부 H2의 사전등록 원본과 DOI는 OSF에서 공개되었다. 공개 묶음의 자료 범위는 조건·정책별 집계, 참조 접근 시각, 분석계획, 동결 출처의 해시 및 집계 검산 코드이다. 원 연구의 MIMIC 참조는 기기 자동판독이며 독립 임상 진단 성능을 추정하지 않는다.

- [외부 H2 OSF 사전등록 DOI](https://doi.org/10.17605/OSF.IO/B9XQN)
- [PhysioNet MIMIC-IV-ECG v1.0 공식 배포](https://physionet.org/content/mimic-iv-ecg/1.0/)

## 후속 분석 공개 증빙

[2026년 12월 후속 실험 5묶음](10_followup_experiments/README.md)에 집계, 표·그림, 분석 계획과 편차 기록을 정리했다.

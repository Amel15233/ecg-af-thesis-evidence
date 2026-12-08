# T2882 E10 보안 보조 평가

원천 동결 실행은 `thesis_v8_1_cinc_t2882_r1`이다. 평가 표본은 CinC 2017 T 2,882건이다. E10a의 V01–V08과 E10b의 H01–H04는 정책 간 관측값을 대조하는 조건 식별자이다.

- [E10a 조건별 제공·오류 건수](E10a_condition_results.csv)와 [정책별 요약](E10a_aggregate.csv)
- [E10b 무작위 라벨 반전](E10b_random_condition_results.csv), [오류 은닉 조건별 인증과 위험 초과](E10b_error_hiding_condition_results.csv), [유형 합계](E10b_aggregate.csv)
- [입력·실행 출처](INPUTS_summary.json), [집계 검산 노트북](E10_aggregate_verification.ipynb), [검산 결과](E10_reviewer_verification.json)

E10b 오류 은닉에서 인증된 각 200회 중 관측 위험 목표를 넘은 횟수는 M2 196회(98.0%), M3 153회(76.5%), M4 195회(97.5%)였다. 조건별 CSV에 취합 근거가 있다. 검산 노트북은 조건별 건수로 논문에 보고한 비율과 분모를 확인한다.

## 실행 파일 식별과 논문 근거

- [E10 실행 근거 목록](E10_run_evidence.json)은 심사에 사용한 원본 노트북의 SHA-256, 선언된 실행 ID와 완료 기록을 연결한다. 논문의 방법은 해당 실행의 설계를 기술하며 결과값은 조건별 집계에서 확인한다.
- [E10a 완료 결과 보고서](E10a_results.md)에는 논문 표 67의 대조군과 여덟 조건에 대한 분자·분모가 있다.

## 대조 대비 새 오판정 중 보류

- [M3 조건별 짝 건수](E10a_M3_paired_new_error_counts.csv)는 대조에서 맞았으나 변형 후 틀린 기록과 그중 보류한 기록의 수를 담는다. 논문 표 67의 분자와 분모를 확인할 수 있다. 원 실행 E10a 집계의 SHA-256은 `4e458a81a0f26e6917f5c2e48e66bbbf7e540d9f2e60cc5c9f3a68b069948ff0`이다.
- E10b의 비교에는 SGR과 CRC를 포함한다. 배포한 집계에서 오류 은닉 조건의 인증 후 위험 목표 초과는 SGR 125/200회, CRC 200/200회이다. 원 실행 E10b 집계의 SHA-256은 `5a3f69ba452076c058a96ae2ba3092181a569a7153638e2318534f488ebac313`이다.

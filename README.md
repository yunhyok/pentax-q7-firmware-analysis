# PENTAX Q7 펌웨어 1.01 분석

**[12월 13일 연구 결산과 미해결 과제](docs/review-20261213.md)** · 2026년 12월 14일 00시(KST) 신규 해석 종료

리코가 배포한 Q7 펌웨어 `fwdc603p.bin`에서 프로그램을 꺼내 압축을 풀고 카메라가 업데이트를 설치하고 색을 처리하고 초점을 맞추고 메뉴 글자를 그리는 코드를 추적한 연구 기록입니다.

**문서는 여기서 읽습니다 → [https://yunhyok.github.io/pentax-q7-firmware-analysis/](https://yunhyok.github.io/pentax-q7-firmware-analysis/)**

<img src="assets/photos/pentax-q7.jpg" alt="PENTAX Q7" width="320">

<sub>사진: Tomidaooooooo, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), [Wikimedia Commons](https://commons.wikimedia.org/wiki/File:Pentax_Q7_jp475.png) (형식 변환·크기 축소). 자세한 출처는 [assets/photos/CREDITS.md](assets/photos/CREDITS.md).</sub>

> **먼저 알아 둘 점.** 모든 분석은 PC에서 했습니다. 수정한 펌웨어를 카메라에 설치하거나 실행한 적이 없습니다. 이 저장소에는 카메라에 넣을 수 있는 펌웨어가 없고 원본 펌웨어와 거기서 꺼낸 프로그램·심볼 목록·디컴파일 원문도 없습니다.

## 무엇을 알아냈나

세 기종(K-3 Mark III, K-3 II, Q7)을 같은 네 가지 질문으로 조사했습니다. Q7에서 온 지점은 다음과 같습니다.

| 질문 | 알아낸 것 | 아직 모르는 것 |
|---|---|---|
| 펌웨어를 고쳐서 다시 만들 수 있는가 | 압축 448블록을 풀었다 다시 압축하면 배포본과 바이트까지 같음. 색 행렬 함수를 C로 다시 짜서 원래 자리에 넣은 파일 생성. 본체 업데이트와 렌즈 펌웨어 검증 코드(`fwlq101`·`fwlq102`) 추적 | 카메라가 수정본을 받아들이는지, 부팅하는지, NAND·렌즈 플래시에 실제로 기록되는 과정 |
| 카메라의 색은 어떻게 만들어지는가 | Custom Image 색 표 123건·다섯 루틴 에뮬레이션 검증 및 실물 DNG 카메라 JPEG 10종 비교, [Cross Processing 프리셋 3개의 채널별 감마와 3차원 격자 검증](docs/color-engine-tables.md#cross-processing의-세-프리셋), [프리셋 세 개의 설정값(Muted, 채도 +4, 대비 −4)과 메이커노트 0x0235, JPEG 한 장 비교](docs/color-engine-tables.md#프리셋-세-개의-설정값과-메이커노트), [셔플 780건과 저장값 복원](docs/color-engine-tables.md#셔플과-저장값-복원), [셔플 시드별 선택 분포와 원본 대조 23,784건](docs/color-engine-tables.md#셔플-시드별-선택-분포), [기본 감마가 처음 포화되는 입력 4000과 마지막 격자 입력 4095의 차이](docs/grid-endpoint.md), [사면체 보간의 네 대각선을 세 모드의 JPEG와 비교한 결과](docs/grid-diagonals.md), [Vibrant 11·14번에서 두 채널씩의 분포가 같아도 대각선 순위가 바뀌는 합성 표본](docs/grid-medians.md), [24개 패치로 구별할 수 없는 보간 함수 64가지](docs/grid-continuity.md), [8비트 출력으로 64가지를 구별하는 최소 입력 세 점](docs/grid-probes.md), [세 점에 필요한 다섯 격자층과 Bright의 출력 오차 한계 ±1](docs/grid-limits.md), [입력 ±2와 출력 ±1을 함께 허용하면 세 모드 공통 네 점, 모드별 세 점](docs/grid-joint.md), [화이트밸런스 프리셋 9종의 DNG 이득 18개를 재현한 정수식](docs/wb-presets.md), [같은 프리셋 식으로 JPEG 11장의 B 이득을 만들 수 없는 이유](docs/wb-jpeg.md), [리버설 필름의 태양광 이득 계산 10가지를 구별하는 합성 통계](docs/wb-scene.md), [합성 통계의 배수별 이득과 274배 경계](docs/wb-scale.md), [DNG 메이커노트 0x021d와 색 행렬을 72가지 순서로 비교한 결과](docs/makernote-021d.md), [Natural의 729점 중 암부 색차가 달라지는 313점](docs/shadow-chroma.md), [모노톤 기본 필터에서 RGB가 달라지는 613점](docs/monochrome-grid.md), [보간과 반올림 뒤 5번 패치만 B가 1 높은 이유](docs/monochrome-patch.md), [모노톤 12번과 6번의 밝기 순서가 뒤집히는 조건](docs/monochrome-luma.md), [채널별 배율을 달리해도 두 회색을 동시에 맞추지 못하는 이유](docs/monochrome-gain.md), HDR 레지스터 전달 조건 추적 | 셔플의 실제 촬영 분포·즐겨찾기 영구 저장·JPEG 비교, 고감도 동적 이득 변화, 실기 회로 내부 |
| AF 동작을 바꿀 수 있는가 | 렌즈 명령과 응답의 흐름, “명령 성공”과 “이동 완료”의 판정 구분, [AF 작업 스레드에서 찾은 이벤트 설정 호출 네 곳](docs/af-exit-sites.md), [렌즈 작업자와 일반 VD 통신에서 찾은 셔터 닫기 호출 두 곳](docs/shutter-routes.md), [AF 최대 속도 변환에서 240으로 나누면 달라지는 입력 353개](docs/af-speed.md), [초점 위치 계산 여섯 방식을 구별하는 두 입력](docs/af-fit-probes.md), [초점 추정기 호출 직전에 정해지는 두 인수](docs/af-fit-callers.md), [AF 완료 판정에서 0을 일곱 번째와 여덟 번째에 읽을 때의 차이](docs/af-cache-order.md) | 종료 신호를 보내는 위치, 실제 렌즈 통신·모터 이동·초점 정확도 |
| K-3 Mark III의 화면을 옮길 수 있는가 | 색공간 메뉴 화면의 선택·확정·취소부터 글꼴 로딩과 글자 픽셀까지, [48×48 축소에서 sRGB 85열 중 7열의 선택 차이](docs/colorspace-sampling.md), [축소 전후 팔레트 번호별 픽셀 수 비교](docs/colorspace-palette.md), [선택 강조에 같은 최종 버퍼를 만드는 그리기 순서 40가지](docs/colorspace-highlight-order.md), [sRGB 글자와 선택 강조 중 어느 쪽을 나중에 그렸는지 알려 주는 위치](docs/colorspace-overlay.md), [AdobeRGB의 끝 세 글자로 그리기 순서를 구별하는 18행 검사 조건](docs/colorspace-adobergb.md) | 실제 버튼 입력에서 LCD까지, 실제 색 |

세 기종을 나란히 비교한 현황은 [세 기종 연구 본부](https://yunhyok.github.io/pentax-k3iii-firmware-analysis/analysis/research-program.html)에 있습니다.

## 문서 안내

주제마다 안내 문서가 있습니다. 안내 문서에서 전체 그림을 본 뒤 세부 문서로 들어가면 읽기 쉽습니다.

| 주제 | 안내 문서 |
|---|---|
| 시작하기 | [개요](https://yunhyok.github.io/pentax-q7-firmware-analysis/) · [펌웨어 파일 구조](https://yunhyok.github.io/pentax-q7-firmware-analysis/structure-report.html) · [압축 복원과 주요 함수 300개](https://yunhyok.github.io/pentax-q7-firmware-analysis/deep-report.html) · [용어집](https://yunhyok.github.io/pentax-q7-firmware-analysis/glossary.html) |
| 업데이트와 재패킹 | [업데이트·재패킹 안내](https://yunhyok.github.io/pentax-q7-firmware-analysis/guide-update.html) |
| 색 처리와 HDR | [색 처리·HDR 안내](https://yunhyok.github.io/pentax-q7-firmware-analysis/guide-color.html) |
| AF와 렌즈 제어 | [AF·렌즈 안내](https://yunhyok.github.io/pentax-q7-firmware-analysis/guide-af.html) |
| 화면과 글꼴 | [화면·글꼴 안내](https://yunhyok.github.io/pentax-q7-firmware-analysis/guide-ui.html) |

문서는 결과마다 얼마나 확실한지를 네 가지로 표시합니다: **확인**(원본 코드를 PC 에뮬레이터에서 실행해 관측), **정적 분석**(코드를 읽어서 판단), **모델**(실물 대신 넣은 값), **미확인**. 자세한 뜻은 [개요의 “검증 수준 읽는 법”](https://yunhyok.github.io/pentax-q7-firmware-analysis/#levels)에 있습니다.

GitHub에서 HTML 파일을 열면 소스가 보입니다. 오프라인으로 읽으려면 저장소를 내려받아 `index.html`을 브라우저로 여세요.

## 직접 확인하기

펌웨어 없이, 공개된 문서·근거 파일·도구가 서로 맞는지 검사합니다. Python 3.10 이상과 표준 라이브러리만 있으면 됩니다.

`tools/build_all.py`와 `tools/site_chrome.py`를 실행하려면 Git으로 복제한 저장소가 필요합니다. 릴리스 ZIP은 압축을 풀고 `index.html`을 브라우저에서 열어 읽을 수 있습니다.

```bash
python -m unittest discover -s tests -v
python tools/pentax_lz.py --self-test
python tools/verify_report.py
```

리코 공식 사이트에서 받은 `fwdc603p.bin`이 있으면 공개한 측정값 전체를 다시 계산해 비교할 수 있습니다. 출력 경로는 새 경로여야 합니다.

```bash
python tools/inspect_q7.py fwdc603p.bin --output .private/recheck.json --private-dir .private/recheck-elf
python tools/verify_report.py --firmware fwdc603p.bin
```

디컴파일까지 다시 하려면 Ghidra 12.1과 JDK 21이, 원본 명령 재실행에는 angr 10.0.5가 필요합니다. 파일 오프셋과 ELF 주소는 다른 값이며 정적 분석 결과를 카메라 실행 결과로 읽으면 안 됩니다.

## 문서를 고치는 방법

루트의 `*-report.html`과 `index.html`은 생성물입니다. 직접 고치지 않습니다.

| 고칠 것 | 위치 |
|---|---|
| 본문 글과 그림 | `analysis/<이름>-template.html` |
| 근거 파일에서 뽑는 표와 수치 | `tools/build_<이름>_report.py` |
| 문서 목록과 순서, 상단 메뉴 | `site-map.json` |
| 안내 문서와 용어집 | 루트의 `guide-*.html`, `glossary.html` (직접 편집) |

고친 뒤에는 전체를 다시 만들고 검사합니다.

```bash
python tools/build_all.py
python tools/verify_report.py
```

## 저장소 구성

| 경로 | 내용 |
|---|---|
| `index.html`, `*-report.html`, `guide-*.html`, `glossary.html` | 분석 문서 |
| `analysis/*-template.html` | 문서 템플릿 |
| `analysis/*.json` | 측정 결과(근거 파일). `analysis/hq-status.json`은 연구 목표별 상태 기록 |
| `tools/` | 분석 도구(`inspect_q7.py`, `check_*.py`), 근거 검사(`verify_*.py`), 문서 생성(`build_*.py`) |
| `source/reconstructed/` | 직접 작성한 재구성 C 코드 |
| `tests/` | 단위 테스트 |
| `assets/` | 문서 스타일과 사진 |
| `docs/color-engine-tables.md` | Custom Image 색 엔진의 숫자 표(행렬·톤 곡선)와 그 표를 조합하는 계산식, 기본 감마와 3차원 표, K-3 Mark III와의 대응, Q7로 찍은 사진의 카메라 JPEG과 비교한 결과. 값은 `analysis/color-engine-tables.json` |
| `docs/audit/` | 문서 검수 기록 (무엇을 확인했고 무엇을 고쳤는지, 판단이 필요한 항목) |
| `docs/releases/` | 릴리스 노트 |

## 릴리스

[릴리스 목록](https://github.com/yunhyok/pentax-q7-firmware-analysis/releases)에서 문서와 도구를 묶은 ZIP과 SHA-256을 받을 수 있습니다. `docs/releases/<태그>.md`를 main에 병합하면 릴리스 워크플로가 검사를 돌린 뒤 릴리스를 만듭니다.

## 공개 범위

공개 자료는 직접 작성한 분석 도구, 측정 결과, 문서입니다. 원본 BIN, 추출한 ELF, 전체 심볼 목록, 디컴파일 원문은 공개하지 않습니다. 리코의 공식 프로젝트가 아닌 독립 분석 기록입니다. 사진의 라이선스는 [assets/photos/CREDITS.md](assets/photos/CREDITS.md)에 따로 적었습니다.

## 관련 저장소

- [K-3 Mark III 펌웨어 분석](https://github.com/yunhyok/pentax-k3iii-firmware-analysis) — 세 기종 연구 본부와 Lightroom 색 프로파일 연구 포함
- [K-3 II 펌웨어 분석](https://github.com/yunhyok/pentax-k3ii-firmware-analysis)

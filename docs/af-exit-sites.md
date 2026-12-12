# Q7 1.01에서 AF 종료 이벤트를 어디서 보내는가

2026-12-12 · 공개 기록의 정적 대조

AF 시퀀스를 멈출 때 기다리는 신호는 `0x08`입니다. 이 신호를 보내는 곳을 찾기 위해 AF 작업 스레드에서 어떤 함수들이 이벤트를 설정하는지 조사했습니다. **일반 스캔과 워블 스캔에서 각각 한 곳씩, `CAFDataServer_AFStop` 호출과 가까운 위치에 `EventFlag_Set` 호출이 있습니다.** 두 곳 모두 이벤트 객체와 마스크를 확인해야 발신자인지 알 수 있습니다.

## 작업 스레드에서 직접 호출을 따라가면

`AfMain_Thread`가 `0x80411528`에서 `AfMain_Thread_sub`를 부릅니다. 이 함수 안에 `WobbAfMain_Thread`를 부르는 지점(`0x8038492c`)과 `StopAF`를 부르는 지점(`0x80384084`)이 있습니다. 공개된 AF 함수 사이의 직접 호출만 따라가면 시작 함수를 포함해 30개 함수가 연결됩니다. 이 안에서 `EventFlag_Set`을 직접 부르는 위치는 네 곳입니다.

| 함수 | 이벤트 설정 호출 위치 | 같은 함수 안에서 주소 순으로 이웃한 호출 |
|---|---|---|
| `AfMain_Thread_sub` | `0x8038433c` | 12바이트 앞의 `0x80384330`에서 `CAFDataServer_AFStop` 호출 |
| `WobbAfMain_Thread` | `0x80381e64` | 16바이트 앞의 `0x80381e54`에서 `CAFDataServer_AFStop` 호출 |
| `AfMain_Thread_sub` | `0x8038407c` | 8바이트 뒤의 `0x80384084`에서 `CAutoFocusService_StopAF` 호출 |
| `StopAF` | `0x80378670` | 앞의 `0x80378648`에서 `EventFlag_Wait` 호출 |

첫 두 행은 같은 대상 `CAFDataServer_AFStop`(`0x804112cc`)을 부른 위치와 이벤트를 설정하는 위치 사이에 다른 호출이나 점프가 **전송 목록에 기록되지 않은** 경우입니다. 세 번째 행의 `CAutoFocusService_StopAF`(`0x803785c0`)는 별도 함수입니다. 거리 단위는 호출 지점의 가상 주소 차이입니다. 조건 분기와 인수 준비가 전부 공개된 것은 아니며, 두 지점이 한 경로에서 실행된다고 단정할 수 없습니다.

## 주소 순서와 실행 순서가 뒤집히는 반례

[기존 정지 시험](../analysis/af-completion.json)의 `notify-active-sleeping`과 `separate-exit-wait`에서는 잠든 시퀀스를 깨우려고 **먼저 `0x10`을 설정하고 이어서 `0x08`을 기다립니다.** 두 함수 모두 대기 호출의 주소가 설정 호출보다 작습니다.

| 시험에 포함된 함수 | 대기 호출 위치 | 설정 호출 위치 |
|---|---|---|
| `StopAF` | `0x80378648` | `0x80378670` |
| `WaitAFComplete` | `0x80378840` | `0x80378860` |

이전 시험은 이벤트 전달을 모델로 대신했습니다. 이 두 사례만 봐도 같은 설정 함수(`0x80125c24`)를 호출했다는 사실로는 종료 신호인지 구별할 수 없습니다. 시퀀스 종료와 실제 렌즈 정지도 구별해야 합니다.

## 범위와 재현

[기준 커밋](https://github.com/yunhyok/pentax-q7-firmware-analysis/tree/a87dbf170863ba87cdbc17c21568f4f9548ae826)의 [주요 함수](../analysis/deep-evidence.json), [초점 계산](../analysis/portability-evidence.json), [렌즈 정책](../analysis/lens-foundation.json), [AF 완료 판정](../analysis/af-completion.json)에서 이름이 `CAutoFocusService_`로 시작하는 함수 기록을 각각 29·13·11·5개 골랐습니다. 네 자료는 같은 펌웨어에서 파생됐습니다. 입력 해시와 세 자료에 있는 분석 ELF 해시를 대조하고, 같은 주소의 함수는 이름·범위·해시·전송 목록이 일치할 때만 한 번 셌습니다.

- 중복을 뺀 42개 함수에서 MIPS 직접 호출 765건의 목적지를 다시 계산했습니다. 각 호출 위치에 4를 더한 값의 상위 4비트와 명령의 하위 26비트를 왼쪽으로 두 칸 옮긴 값을 결합해 기록된 목적지와 대조했습니다.
- `EventFlag_Set` 호출은 42개 함수 전체에 여덟 곳입니다. 표 밖의 네 곳은 `WaitAFComplete` 한 곳, `CAFSequenceStart` 한 곳, `FocusMakeAreaContrastDataForHardAf` 두 곳입니다. [결과](../analysis/af-exit-sites.json)의 `thread_call_sites`는 시작 함수에서 해당 함수까지 거치는 최단 직접 호출 경로 한 개입니다. `null`은 이 범위에서 경로를 찾지 못했다는 뜻입니다.
- 42개 함수에는 목적지가 정해지지 않은 간접 호출·점프가 17건 있습니다. 연결된 30개 함수가 직접 부르는 AF 함수 중 아홉 개는 네 자료에 함수 본문 범위가 없습니다. 이 조사로 전체 발신 후보를 한정할 수 없습니다.

저장소 루트에서 Python 3.10 이상과 표준 라이브러리로 실행합니다.

```bash
python tools/check_af_exit_sites.py
python -m unittest discover -s tests -p 'test_af_exit_sites.py' -v
```

[검사 코드](../tools/check_af_exit_sites.py)는 호출 대상을 다시 계산해 너비 우선으로 탐색합니다. [테스트](../tests/test_af_exit_sites.py)는 기록된 대상과 이름으로 연결된 함수 집합을 더 이상 늘어나지 않을 때까지 구해 결과와 대조합니다. 해시, 중복 기록, 목적지, 함수 이름, 깨우기 마스크가 바뀐 경우도 검사합니다.

이번에는 원본 ELF와 E04의 동일성을 직접 확인할 수 없어 공개 기록만 대조했습니다. 원본 재실행과 실기 확인은 하지 않았습니다. 다음에는 원본 동일성을 확인한 뒤 표의 첫 두 지점과 세 번째 지점에서 호출 인수와 지연 슬롯을 확인합니다. 대기 측과 같은 이벤트 객체를 쓰는지, 마스크에 `0x08`이 있는지, 정지 분기에서 그 호출까지 실제로 이어지는지 순서대로 검증합니다.

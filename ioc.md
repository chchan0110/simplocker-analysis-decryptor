# IOC (Indicators of Compromise)

URL과 도메인은 실수로 접속하지 않도록 `hxxp`, `[.]` 형태로 표기했습니다.

## 파일 해시

| 종류 | 값 |
|---|---|
| SHA-256 | `7f3b225ab7a1455a5128bf9db9f68ccdf8e20a2bb8611b9b709cddcf421b8739` |
| SHA-1 | `2749641f49bbc8bd47cee0bf2baa2f42017c8377` |
| MD5 | `6fdbd3e091ea01a692d2842057717971` |

## 네트워크

| 종류 | 값 | 비고 |
|---|---|---|
| URL | `hxxp://xvideos-app[.]com/remote/9100838319/` | 180초 주기 HTTP 요청, 200 응답 시 `STOP_POLLING` |
| 전송 데이터 | `{"type":"locker check","device id":<IMEI 앞 10자리>,"client number":"4"}` | JSON |

## 호스트 지표

| 종류 | 값 |
|---|---|
| 패키지명 | `org.simplelocker` |
| 서비스 | `.MainService`, `.DecryptService` |
| 리시버 | `.ServiceStarter`(BOOT_COMPLETED), `.SDCardServiceStarter`, `.MessageReceiver`(SMS_RECEIVED, priority 999) |
| 암호화 파일 확장자 | `.enc` (원본 파일명 뒤에 추가) |
| SharedPreferences | `AppPrefs` : `FILES_WAS_ENCRYPTED`, `FILES_WAS_DECRYPTED`, `DISABLE_LOCKER`, `STOP_POLLING` |
| 서비스 Intent Action | `com.locker.MainServiceStart` |

## 암호화 관련 문자열

| 종류 | 값 |
|---|---|
| 키 재료 | `jndlasf074hr` (SHA-256 → AES-256 키) |
| 알고리즘 | `AES/CBC/PKCS7Padding`, IV = 16바이트 0 |
| SMS 복호화 트리거 | 본문에 `stopec` 포함 |

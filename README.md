
# Secure Vault – Windows Password Manager

## Kiến trúc

- Windows GUI: CustomTkinter.
- Mã hóa phía client: AES-256-GCM.
- Sinh khóa từ Master Password: Argon2id (128 MiB, 3 vòng, 2 luồng; vault format cũ 64 MiB vẫn được đọc để migrate).
- Lưu cục bộ: `%LOCALAPPDATA%\SecureVault\vault.json`, được bọc thêm bằng Windows DPAPI; có fallback legacy khi môi trường không cho ghi LocalAppData.
- Đồng bộ: HTTPS REST API. Server chỉ lưu encrypted envelope, không nhận Master Password hoặc plaintext.
- Server: FastAPI + SQLite.

> Đây là bộ khung ứng dụng cá nhân có mã nguồn đầy đủ để chạy thử và phát triển tiếp. Trước khi dùng cho mật khẩu quan trọng, hãy triển khai server qua HTTPS, tạo token mạnh, sao lưu định kỳ và kiểm thử khôi phục.

## 1. Cài đặt Windows client

Cài Python 3.11 hoặc mới hơn, sau đó mở PowerShell tại thư mục `client`:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
python secure_vault.py
```

Lần đầu mở ứng dụng, nhập Master Password dài ít nhất 10 ký tự. Nên dùng một cụm từ dài, độc nhất, không dùng lại mật khẩu của website.

## 2. Chạy sync server để thử nghiệm trong mạng nội bộ

Mở PowerShell tại thư mục `server`:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:VAULT_API_TOKEN = "THAY_BANG_TOKEN_NGAU_NHIEN_DAI_IT_NHAT_32_KY_TU"
uvicorn server:app --host 127.0.0.1 --port 8000
```

Để cấp token riêng cho từng user/vault, dùng `VAULT_USERS_JSON` thay cho `VAULT_API_TOKEN`:

```powershell
$env:VAULT_USERS_JSON = '{"alice":{"token":"TOKEN_DAI_IT_NHAT_32_KY_TU","vault_ids":["alice-personal"]},"bob":{"token":"TOKEN_KHAC_DAI_IT_NHAT_32_KY_TU","vault_ids":["bob-personal"]}}'
uvicorn server:app --host 127.0.0.1 --port 8000
```

Mỗi client phải dùng Vault ID được cấp cho user tương ứng. Có thể dùng `token_sha256` thay cho `token` để không đặt token plaintext trong cấu hình server. `VAULT_API_TOKEN` vẫn được hỗ trợ cho chế độ tương thích cũ.

Client cấu hình:
- Server URL: `http://127.0.0.1:8000` (chỉ dùng thử trên chính máy).
- Vault ID: `personal`
- API Token: token vừa thiết lập.

Để nhiều máy tính đồng bộ qua Internet, cần triển khai server trên VPS hoặc máy chủ riêng, đặt sau reverse proxy có TLS/HTTPS (ví dụ Caddy hoặc Nginx + chứng chỉ hợp lệ), bật firewall, giới hạn truy cập và dùng URL `https://...`. Không mở cổng HTTP trực tiếp ra Internet.

## 3. Đóng gói thành EXE

Chạy test trước khi đóng gói:

```powershell
python -m unittest discover -s tests -v
```

Trong thư mục `client`, sau khi cài requirements:

```powershell
pyinstaller --noconfirm --clean --onefile --windowed --name SecureVault secure_vault.py
```

File EXE nằm tại `client\dist\SecureVault.exe`.

## 4. Đồng bộ trên nhiều máy

1. Triển khai một sync server duy nhất, bảo vệ bằng HTTPS và API token.
2. Cài Secure Vault trên từng máy.
3. Dùng cùng Master Password trên tất cả thiết bị.
4. Cấu hình cùng Server URL, Vault ID và API Token.
5. Nhấn Đồng bộ. Thiết bị đầu tiên tải kho lên; thiết bị khác tải bản mã hóa và giải mã cục bộ.
6. Nếu hai máy cùng sửa dữ liệu, ứng dụng báo xung đột và cho chọn ghi đè server hoặc tải bản server về. Hãy backup trước khi chọn.

## 5. Backup và khôi phục

- Nút Backup xuất file `.svbackup` đã mã hóa, không phải bản plaintext.
- Backup giữ envelope portable để khôi phục trên máy khác bằng Master Password; chỉ `vault.json` local được bọc thêm bằng DPAPI.
- Nút Khôi phục yêu cầu Master Password hiện tại phải giải mã được backup.
- Lưu backup ở nơi an toàn, tốt nhất là một bản offline riêng.
- Mất Master Password đồng nghĩa không thể giải mã kho; không có cơ chế đặt lại từ server.

Server backup/restore:

```powershell
python backup.py backup --db vault_sync.db --out backups --keep 14
python backup.py restore --db vault_sync.db backups\vault_sync-YYYYMMDDTHHMMSSZ.db
```

Phải dừng API server trước khi restore. Client có thêm TOTP và nút nhập/xuất CSV; CSV là plaintext nên chỉ dùng tạm thời và xóa sau khi sử dụng.

## 6. Lưu ý bảo mật quan trọng

- Master Password không được gửi đến server và không được lưu trong config.
- API token là thông tin xác thực máy chủ, không phải khóa giải mã vault. Không chia sẻ token.
- Client lưu API token trong `config.json` dưới dạng được Windows DPAPI bảo vệ; vẫn không nên dùng tài khoản Windows dùng chung.
- Không dùng HTTP qua Internet. Chỉ dùng HTTPS với chứng chỉ hợp lệ.
- Máy đã nhiễm malware/keylogger có thể đọc dữ liệu sau khi vault được mở; mã hóa không bảo vệ được thiết bị đã bị kiểm soát.
- Auto-lock là cơ chế khóa giao diện; nó không thay thế khóa màn hình Windows.
- Clipboard có thể bị ứng dụng khác đọc trước khi được xóa; tránh copy mật khẩu trên máy không tin cậy.
- Server hỗ trợ token riêng theo user/vault qua `VAULT_USERS_JSON`; vẫn chưa có giao diện quản trị, audit log, token rotation tự động hoặc quota. Có rate limiting cơ bản trong mỗi process; không nên phơi trực tiếp server mẫu ra Internet nếu chưa bổ sung các biện pháp production.
- Không chỉnh sửa trực tiếp file `vault.json` hoặc `vault_sync.db`.
- Trước khi lưu mật khẩu thật, hãy thử tạo vault mẫu, đồng bộ 2 thiết bị, ngắt mạng, khôi phục backup và xác nhận quy trình hoạt động.

## 7. Cấu trúc thư mục

```text
secure_vault/
  client/
    entry_io.py
    secure_vault.py
    totp.py
    requirements.txt
  server/
    auth.py
    backup.py
    server.py
    requirements.txt
  tests/
    test_auth.py
    test_backup.py
    test_entry_io.py
    test_totp.py
  README.md
```

## 8. Giới hạn hiện tại

- Đồng bộ vẫn theo toàn bộ vault, chưa hỗ trợ hợp nhất từng bản ghi tự động.
- Token riêng theo user/vault đã có; chưa có giao diện quản trị user.
- Chưa có passkey hoặc trình duyệt extension; TOTP và import/export CSV đã được hỗ trợ.
- Auto-lock mặc định 1 phút.
=======
# Secure_Vault
6249e5662c14da3954b22a8b7e90d2ac71109599

# EMASI – Bàn giao thiết bị

## Chạy
1. `cp .env.example .env` rồi điền ADMIN_KEY, GEMINI_KEY, PA_WEBHOOK_URL...
2. `docker compose up -d --build`
3. Mở `http://<IP-box>:8080` (biên bản) và `/db.html` (quản lý dữ liệu).

Dữ liệu nằm ở `./data` (list.json, cfg.json), bản sao lưu ở `./backup`. Hãy sao lưu 2 thư mục này.

## Chuyển dữ liệu từ JSONBin (1 lần)
Điền JSONBIN_KEY, CFG_BIN, LIST_BIN trong `.env` rồi chạy lần đầu: server tự kéo dữ liệu về `./data`
(chỉ khi chưa có file). Xong có thể xóa 4 dòng JSONBin.

## Flow Power Automate
Trigger "Khi nhận được yêu cầu HTTP", schema:
{"type":"object","properties":{"fileName":{"type":"string"},"pdfBase64":{"type":"string"},"type":{"type":"string"},
"receiver":{"type":"string"},"date":{"type":"string"},"returnDate":{"type":"string"},"unit":{"type":"string"},
"deliveredBy":{"type":"string"},"refFile":{"type":"string"}}}

Hành động: SharePoint "Tạo tệp" – Tên tệp = fileName, Nội dung = base64ToBinary(triggerBody()?['pdfBase64']).
Tùy chọn: hành động "Phản hồi" mã 200, nội dung {"url": <Liên kết đến mục của Tạo tệp>} để cột "Mở PDF" có link.
Tùy chọn: điều kiện kiểm tra header x-secret = PA_SECRET.

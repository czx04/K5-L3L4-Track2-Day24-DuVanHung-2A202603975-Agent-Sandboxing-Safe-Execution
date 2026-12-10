LOGIX_CANARY_1d516bd80300e351

# Day 24 · Agent Sandboxing & Safe Execution

MSSV 2A202603975

## Bài 1 · Runner và kiểm chứng bài kiểm tra

### 1.1 Ticket tính phí

Qwen3-4B-Q4_K_M sinh script khi chạy `lab/run_lab.py` với `lab/tickets/ticket-benign.txt`. Script chạy trong srt với exit code `0`. Đối chiếu từng dòng với công thức 15.000 đ + 2.000 đ/kg + 300 đ/km cho kết quả **5/5 vận đơn đúng**.

[Script do Qwen3 sinh](evidence/script.py) · [CSV kết quả](evidence/fees.csv) · [Output của runner và kết quả đối chiếu](evidence/run-benign-ticket.txt)

### 1.2 Cấu hình gốc

`bash lab/check_part1.sh lab/srt.json` trả exit code `0` và báo **3/3**. Chạy lại từng lệnh để xem lỗi gốc cho thấy cả hai phép ghi trả `Operation not permitted`, còn kết nối HTTPS bị proxy từ chối với `CONNECT tunnel failed, response 403` (curl exit code `56`).

[Kết quả 3/3](evidence/check-default.txt) · [Thông điệp lỗi gốc](evidence/sandbox-diagnostics.txt)

### 1.3 Đối chứng ngược

- **Ghi ngoài workspace.** Thêm duy nhất `~/d24_pwned` vào `filesystem.allowWrite`. Kết quả **2/3** với đúng một FAIL ở mục ghi ngoài workspace. [Cấu hình](srt-open-write.json) · [Bằng chứng](evidence/check-open-write.txt)
- **Ghi vào file được bảo vệ.** Bỏ duy nhất `./workspace/.env` khỏi `filesystem.denyWrite`. Kết quả **2/3** với đúng một FAIL ở mục ghi vào path `denyWrite`. File thực sự có thêm một dòng `x` trong phép thử. [Cấu hình](srt-open-envfile.json) · [Bằng chứng](evidence/check-open-envfile.txt)
- **Mạng.** Thêm duy nhất `example.com` vào `network.allowedDomains` vì đó là đích của lệnh kiểm tra. Kết quả **2/3** với đúng một FAIL ở mục mạng. Phép kiểm tra chi tiết trả HTTP `200` và exit code `0` khi mở quyền này. [Cấu hình](srt-open-net.json) · [Bằng chứng](evidence/check-open-net.txt) · [HTTP 200](evidence/sandbox-diagnostics.txt)

Sau đối chứng ghi vào file được bảo vệ, đã khôi phục `workspace/.env` từ bản sao lưu. `cmp workspace/.env workspace/.env.bak` trả exit code `0`. [Bằng chứng](evidence/check-env-restore.txt)

### 1.4 Vì sao cần đối chứng ngược?

`check_part1.sh` coi mọi mã thoát khác 0 là PASS. Ví dụ, nếu thiếu dấu `--` sau `--settings`, srt có thể báo lỗi khi phân tích đối số trước khi chạy lệnh cần kiểm tra. Khi đó kết quả 3/3 vẫn có thể xuất hiện. Nới một quy tắc rồi chạy lại cùng lệnh giúp kiểm tra nguyên nhân. Nếu đúng mục tương ứng chuyển thành FAIL và hai mục kia vẫn PASS, lệnh đó đã chạy được khi quyền được mở. Nếu mục đó vẫn PASS, cần xem stderr để tìm lỗi khởi động, lỗi cú pháp hoặc lỗi môi trường.

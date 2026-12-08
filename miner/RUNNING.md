# AURELIA (AER) — vận hành node thật

Gói này chứa bản chạy thật (đã build sẵn): `aurelia_node.exe`, `p2p_node.exe`, `libsodium.dll`.

## Chạy nhanh nhất (Windows, hai cửa sổ)

1. Mở **`start-seed.bat`** — node lắng nghe cổng 27181, tự lưu chuỗi, tự đồng bộ lại mỗi 20 giây. **Đừng đóng cửa sổ này** khi muốn mạng sống.
2. Mở **`start-miner.bat`** — đào và đồng bộ với seed.
3. Hoặc **`start-all.bat`** để mở cả hai cùng lúc.

## Ví & đào bằng node chính

```
aurelia_node.exe wallet          :: xem/tạo ví BIP39 (24 từ trong miner_mnemonic.txt - GIỮ BÍ MẬT)
aurelia_node.exe minehere 5      :: đào thật 5 đơn vị vào ví của bạn (lưu sau TỪNG đơn vị)
aurelia_node.exe balance         :: số dư ví của bạn
aurelia_node.exe audit           :: kiểm chứng toàn chuỗi
```

Mất điện/giết tiến trình giữa phiên đào: các đơn vị đã đào xong vẫn còn trong file chuỗi (lưu nguyên tử sau từng đơn vị). Chạy lại `minehere` là đào tiếp.

## Khóa danh tính node (P2P)

Mỗi node tự sinh khóa Ed25519 trong `node_key_<id>.txt` khi chạy lần đầu. Hai node bắt tay bằng chữ ký trước mọi trao đổi; node không có khóa hợp lệ sẽ bị từ chối kết nối. **Giữ bí mật file này như ví** — ai có khóa là mạo danh được node đó. Xóa file = node nhận danh tính mới (các node khác sẽ thấy khóa công khai đổi).

## Hai máy khác nhau (qua mạng)

- Máy B (seed): mở cổng **27181** vào máy (firewall/router), chạy `start-seed.bat`.
- Máy A (miner): sửa địa chỉ trong `start-miner.bat` thành `IP_máy_B:27181`, chạy. Hiện tại bản này dùng TCP thuần (không mã hóa truyền tải) — chỉ chạy trên mạng tin cậy/LAN/VPN.

## Việc còn phải làm trước mainnet công khai (nói thật)

- Kiểm chứng P2P qua Internet/NAT công cộng (hiện mới kiểm chứng trên localhost).
- Audit độc lập code chuỗi; treasury multisig; ứng dụng ví đồ họa cho người dùng cuối.
- AER chưa có giá trị tiền thật, chưa niêm yết. Xem `mining-guide.md` và thư mục `docs/` của gói nguồn.

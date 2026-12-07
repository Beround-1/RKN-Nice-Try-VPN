# RKN, Nice Try VPN

Нативный Windows VPN-клиент на базе **Rust + WebView2 + sing-box** с дизайном **Cosmic Glass**.

## Возможности
- **Протоколы:** `VLESS` (`XTLS-Reality`, `Vision`), `VMess`, `Trojan`, `Shadowsocks`, `Hysteria2`, `TUIC`, `WireGuard`.
- **Режимы работы:** `System Proxy` (без прав администратора) и `TUN` (через UAC).
- **Импорт:** ссылки, буфер обмена (`Ctrl+V`), файлы `.conf`/`.txt`, URL-подписки с квотами, drag-and-drop и оффлайн-распознавание QR-кодов (`jsQR`).
- **Маршрутизация:** профили `Smart RU`, `Глобальный`, `Игровой`, `Свои правила`, правила по процессам `.exe` и доменам, DoH DNS Anti-Leak, блокировка рекламы и Kill Switch.
- **Телеметрия и оформление:** 20 тем (включая 14 авторских Cosmic Glass), DWM Mica/Acrylic стекло, живые графики скорости, таблица активных соединений Clash API, консоль логов и учёт трафика.

## Сборка
```powershell
cargo +stable-x86_64-pc-windows-gnu build --release
```

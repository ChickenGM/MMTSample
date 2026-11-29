# Hợp đồng C4: Giao thức IPC giữa Service và Tray UI (Named Pipe)

- Đường dẫn production: `\\.\pipe\OpenGuardKidsIPC` (ACL: SYSTEM Full, Authenticated Users Read/Write; service kiểm tra `GetNamedPipeClientProcessId` + Session ID + đường dẫn exe của Tray).
- Đường dẫn kiểm thử (non-admin): tùy biến qua biến môi trường `OGK_IPC_PIPE` hoặc socket/pipe user-scoped.
- Định dạng khung: JSON-lines (`\n` cuối mỗi bản tin, UTF-8).

## Service → Tray
- `{"kind":"state","mode":"ACTIVE|WARN_10|WARN_5|WARN_1|GRACE|LOCKED|PAUSED|OFFLINE|EXPIRED","remaining_sec":3240,"bucket_remaining":{"GAME":1800},"reason":"...","nt6_urls":[...],"emergency_numbers":["111","113","114","115"]}`
- `{"kind":"warn","minutes_left":5,"message":"Còn 5 phút nữa sẽ hết giờ dùng máy hôm nay."}`
- `{"kind":"lock","reason":"Hết thời gian sử dụng hôm nay","actor":"Mẹ Lan","can_request":true}`
- `{"kind":"unlock","reason":"Phụ huynh đã cộng thêm 15 phút"}`
- `{"kind":"blocked","subject":"roblox.com","target_type":"DOMAIN|APP","rule_name":"Nhóm Trò chơi","actor":"Mẹ Lan","reason":"..."}`
- `{"kind":"request_status","request_id":"...","status":"PENDING|APPROVED|DENIED|EXPIRED","response":"..."}`

## Tray → Service
- `{"kind":"hello","pid":1234,"session_id":1}`
- `{"kind":"idle.report","idle_sec":12,"media_active":false,"fullscreen":false,"win_user":"kid"}`
- `{"kind":"request.create","req_kind":"MORE_TIME|WRONG_BLOCK","subject":"...","message":"..."}`
- `{"kind":"consent.child","accepted":true,"text_version":"1.0.0"}`
- `{"kind":"ping"}`

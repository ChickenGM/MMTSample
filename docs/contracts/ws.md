# Hợp đồng C2: Giao thức WebSocket (`/ws/device`)

## Kết nối & Xác thực
- Endpoint: `wss://<host>/ws/device?token=<access_token>` (hoặc header `Authorization: Bearer <access_token>`).
- Keepalive: ping/pong mỗi 20 giây; client reconnect exponential backoff (1s → 2s → 4s … tối đa 30s).

## Server → Agent
```json
{
  "type": "LOCK | UNLOCK | ADD_TIME | POLICY_CHANGED | PAUSE | DELETE_DATA",
  "command_id": "uuid-v4",
  "issued_at": "2026-11-29T10:00:00Z",
  "expires_at": "2026-11-29T10:15:00Z",
  "payload": {
    "minutes": 15,
    "policy_version": 12,
    "deleted_before": "2026-11-29T10:00:00Z",
    "reason": "Phụ huynh gửi lệnh từ xa"
  }
}
```

## Agent → Server (ACK bền)
```json
{
  "type": "ACK",
  "command_id": "uuid-v4",
  "applied_at": "2026-11-29T10:00:01Z",
  "status": "APPLIED | REJECTED_EXPIRED | ALREADY_APPLIED"
}
```
Fallback: Mọi lệnh chưa `ACK` và còn hạn `expires_at` cũng được trả về trong phản hồi `POST /api/v1/agent/heartbeat`.

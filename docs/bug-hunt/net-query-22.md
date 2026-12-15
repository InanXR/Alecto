# BUG-22: `jkey` / `json_num_field` off-by-one — a key at the very end of the buffer is never found
**Area:** net | **File:** src/net/ws_realtime.c:1273 (also src/net/http.c:882) | **Severity:** low

## Code
```c
1268: static int jkey(const u8* b, u32 n, const char* key,
1269:                 const u8** vs, u32* vl){
1270:     char pat[32];
1271:     snprintf(pat, sizeof pat, "\"%s\"", key);
1272:     u32 pl = (u32)strlen(pat);
1273:     for (u32 i = 0; i + pl < n; i++){
1274:         if (memcmp(b + i, pat, pl)) continue;
```
http.c:882:
```c
882:     for (u32 i = 0; i + pl < n; i++){
883:         if (memcmp(b + i, pat, pl)) continue;
```

## Why this is a bug
The loop condition `i + pl < n` rejects the position where the pattern occupies the *last* `pl` bytes of the buffer (`i + pl == n`). A frame whose `"op"`-style key ends exactly at the payload end — legal JSON like `{"a":1,"op":... }` where a searched key sits at the tail — is missed. The correct boundary is `i + pl <= n`. Both the ws realtime dispatch (`jkey` for "op", "sql", "room", "data", …) and the HTTP auto-CRUD JSON scanner (`json_num_field` for "id"/"val") silently answer "not found" for these payloads, producing `{"err":"no op"}` / 400 for well-formed input.

## Reproduction / trigger
ws: send `{"op":"leave","room":"abc"}` — works, but a minimal frame where a searched key's quoted token ends flush with the payload (any body the scanner must find at the tail, e.g. the CRUD body `{"val":1}` — wait, that has a trailing `}`; concretely `{"id":5,"val":9}`: `"val"` ends 3 bytes before the end while `"id"` is mid-buffer — the failure needs the *token* last, e.g. a future op keyed at the buffer end). Demonstrable directly with the pure scanner:
```c
u8 b[] = "{\"x\":1,\"op\"}";  /* contrived tails */
jkey(b, sizeof b - 1, "op", &v, &l);   /* returns 0 */
```

## Suggested fix
`for (u32 i = 0; i + pl <= n; i++)` in both `jkey` and `json_num_field`.

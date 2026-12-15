# BUG-06: pgwire NOTIFY payload silently truncated at the cap on escaped quotes
**Area:** net | **File:** src/net/pgwire.c:1974-1989 | **Severity:** low

## Code
```c
1974:         for (;;){
1975:             if (off >= len)
1976:                 return sess_error(s, "42601", "unterminated NOTIFY payload");
1977:             char c = q[off++];
1978:             if (c == '\''){
1979:                 if (off < len && q[off] == '\''){
1980:                     if (pl < sizeof payload) payload[pl++] = '\'';
1981:                     off++;
1982:                     continue;
1983:                 }
1984:                 break;
1985:             }
1986:             if (pl >= sizeof payload)
1987:                 return sess_error(s, "54000", "NOTIFY payload too long");
1988:             payload[pl++] = c;
1989:         }
```

## Why this is a bug
Regular characters are bounds-checked (`pl >= sizeof payload` → error 54000), but the **doubled-quote escape branch (line 1979-1982) is not**: when `pl == 256`, an escaped quote silently *drops* the character and keeps parsing instead of erroring. The result is a quietly truncated/mangled payload delivered to listeners — the header contract says payloads are "capped at 256 bytes" (pgwire.c:130), not silently corrupted at the cap. A payload of exactly 256 chars followed by an escaped quote loses the quote (and everything still parses), and a 300-char payload whose tail is all doubled quotes passes the length cap check untriggered while producing a wrong value.

## Reproduction / trigger
```
NOTIFY ch, '<256 chars>''tail'
```
The escaped quote and everything after it parses, but the quote character is dropped from the delivered payload.

## Suggested fix
```c
if (off < len && q[off] == '\''){
    if (pl >= sizeof payload)
        return sess_error(s, "54000", "NOTIFY payload too long");
    payload[pl++] = '\'';
    off++;
    continue;
}
```

# BUG-13: plan.c's private FTS tokenizer diverges from a_fts_tokenize — '_' splits differently and long runs are truncated instead of chunked, so MATCH() silently misses indexed terms
**Area:** query | **File:** src/query/plan.c:711-740 vs src/index/fts.c:287-317 | **Severity:** medium (silently missing rows)

## Code
plan.c's copy (the comment claims it "mirrors fts.h's tokenizer
contract"):
```c
711: static int tok_is_word(unsigned char c){
712:     return (c>='a'&&c<='z')||(c>='0'&&c<='9')||(c>=0x80)||(c=='_');
713: }
...
719: static u32 fts_terms(const char* text, char** terms, u32 max){
...
726:         char buf[64];
727:         u32 j = 0;
728:         while (i < len && tok_is_word((unsigned char)text[i])){
729:             unsigned char c = (unsigned char)text[i];
730:             if (c>='A'&&c<='Z') c = (unsigned char)(c-'A'+'a');
731:             if (j < sizeof buf - 1) buf[j++] = (char)c;   /* 63-byte cap,
732:                                                             * rest of run DROPPED */
733:             i++;
734:         }
```
fts.c's real tokenizer (what builds the index):
```c
fts.c:274: static int fts_is_tok_ascii(char c){
          if (c >= 'a' && c <= 'z') return 1;
          if (c >= 'A' && c <= 'Z') return 1;
          if (c >= '0' && c <= '9') return 1;
          return 0;             /* NOTE: '_' is NOT a token character */
      }
fts.c:309:     while (p < j){
              u32 take = j - p;
              if (take > A_FTS_MAX_TERM_BYTES){        /* 64 */
                  take = A_FTS_MAX_TERM_BYTES;
                  ... back up to a UTF-8 boundary ...
              }
              if (fn(ctx, text + p, take) == 0) accepted++;   /* SPLIT into
                                                              * chunks */
              p += take;
          }
```

## Why this is a bug
The query side and the index side disagree on the term vocabulary in
two ways:
1. **'_'**: the index splits `foo_bar` into the terms `foo` and `bar`;
   the planner's MATCH('foo_bar') produces the single term `foo_bar`
   — a term that exists in no posting list. The query returns zero
   documents for text the document plainly contains.
2. **Long runs**: the index chunks >64-byte runs into multiple ≤64-byte
   terms; the planner truncates the query run to 63 bytes and **drops
   the rest**. Even the first chunk mismatches (63 vs 64 bytes), so a
   MATCH on any word longer than 63 bytes silently misses; the tail
   chunks are additionally never searchable from the planner at all.

Every MATCH query containing '_' or a long token returns a subset of
the correct answer with A_OK — the worst failure mode a search engine
has.

## Reproduction / trigger
```sql
-- doc body: 'foo_bar baz'
SELECT * FROM docs WHERE MATCH(body) AGAINST('foo_bar') LIMIT 10;
-- index holds [foo, bar]; query term = [foo_bar] -> 0 hits
```

## Suggested fix
Delete the private copy and route through the contract it claims to
mirror: expose `a_fts_tokenize` (it is already a public entry point,
fts.h) and collect the folded terms into p->terms, capping the COUNT
loudly (see the 8-term cap, separate finding). If the private copy
must stay, at minimum (a) drop `'_'` from tok_is_word, (b) chunk long
runs exactly as fts.c does (64-byte, UTF-8-backup), and (c) reject
runs that would exceed the cap instead of truncating.

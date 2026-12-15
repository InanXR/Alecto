# BUG-07: pgwire `pg_out_cols` reports 2 columns for a 1-column table — reads uninitialized `cols[1]`
**Area:** net | **File:** src/net/pgwire.c:1003-1011 (caller: 1591-1619) | **Severity:** low

## Code
```c
1003:     if (st->n_items == 0){
1004:         if (!have_def){ snprintf(why, 128, "unknown table in SELECT *");
1005:                         return A_ERR_NOTFOUND; }
1006:         for (u32 i = 0; i < 2 && i < def.ncols; i++){
1007:             snprintf(cols[i].name, sizeof cols[i].name, "%s", def.cols[i].name);
1008:             cols[i].oid = pg_col_oid(def.cols[i].type);
1009:         }
1010:         *nout = 2;
1011:         return A_OK;
1012:     }
```
Caller (`pg_copy_out`, line 1596-1609) — runs *before* any planner validation:
```c
1596:     APgwireOutCol cols[2];
1597:     u32 ncols = 2;
1599:     rc = pg_out_cols(s, st, cols, &ncols, why);
```

## Why this is a bug
For `SELECT *` the loop fills `cols[i]` only while `i < def.ncols`, but `*nout` is unconditionally 2. A catalog table with `ncols == 1` (creatable through the C catalog API — `p_create_table` in sql.c only enforces `n_cols <= 16`) leaves `cols[1]` — name and oid — as uninitialized stack, which the caller then feeds to `a_pgwire_row_desc` (`strlen` on a garbage pointer, possible crash) or `pg_copy_out`'s CopyOutResponse. The plain-SELECT path hides this because `a_plan_build` rejects `ncols != 2` first, but `COPY <table> TO STDOUT` calls `pg_out_cols` **before** planning (line 1599 vs 1619).

## Reproduction / trigger
Create a 1-column table via the catalog C API, then `COPY t TO STDOUT;` over the simple protocol. `cols[1].name` is never written; `pg_out_cols` returns `ncols = 2` and downstream code reads it.

## Suggested fix
```c
*nout = def.ncols < 2 ? def.ncols : 2;   /* or reject: 1-column tables are not (k,v) */
```
and have callers reject `ncols < 2` for the wire's 2-column row shape.

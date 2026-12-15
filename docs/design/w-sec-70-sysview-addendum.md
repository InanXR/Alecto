# w-sec item 70 — the ADDITIVE sys.audit_digest row (harvest-union artifact)

**Status: APPLIED at the harvest union (`b001c0b`): `catalog.c` now carries `A_SV_NVIEWS 5` and `sys.audit_digest`; paths moved in the 0.0.2 W7 reorg (src/storage/core/catalog.c, tests/core/test_sysviews.c).** `src/storage/core/catalog.c`
is S-2's landed file (the W-SEC partition); SEC-3 codes against the current
tree and the orchestrator unions this row at harvest. The audit store's
public accessors (`include/audit.h`) are the metric sources; the row is
purely additive — no existing view, metric name, or vid banding moves.

The sysview registry is banded (`sv_vid + vi`), so the new view takes the
NEXT slot (index 4, after `sys.last_error`); every loop in catalog.c reads
`A_SV_NVIEWS`, which this patch raises 4 → 5. The first-boot registration
codec, the per-node store, and the refresh machinery are all
`A_SV_NVIEWS`-driven — nothing else changes.

The patch (applies to `src/storage/core/catalog.c` at the wave's harvest union):

```diff
@@ readers (beside sv_read_err_total)
+/* w-sec item 70: sys.audit_digest — the hash-chained audit store's live
+ * counters, read through the process-global default store (the same
+ * seam the perimeter emits through; no store -> the honest zeros) */
+static u64 sv_read_audit_entries(ACatalog* c){
+    (void)c; AAudit* a = a_audit_default();
+    return a ? a_audit_total(a) : 0;
+}
+static u64 sv_read_audit_head_lo(ACatalog* c){
+    (void)c; AAudit* a = a_audit_default();
+    if (!a) return 0; u8 h[32]; a_audit_head(a, h);
+    return (u64)h[0] | ((u64)h[1] << 8) | ((u64)h[2] << 16) |
+           ((u64)h[3] << 24) | ((u64)h[4] << 32) | ((u64)h[5] << 40) |
+           ((u64)h[6] << 48) | ((u64)h[7] << 56);
+}
+static u64 sv_read_audit_head_hi(ACatalog* c){
+    (void)c; AAudit* a = a_audit_default();
+    if (!a) return 0; u8 h[32]; a_audit_head(a, h);
+    return (u64)h[8] | ((u64)h[9] << 8) | ((u64)h[10] << 16) |
+           ((u64)h[11] << 24) | ((u64)h[12] << 32) | ((u64)h[13] << 40) |
+           ((u64)h[14] << 48) | ((u64)h[15] << 56);
+}
+static u64 sv_read_audit_anchors(ACatalog* c){
+    (void)c; AAudit* a = a_audit_default();
+    return a ? a_audit_anchors(a) : 0;
+}
+static u64 sv_read_audit_ok(ACatalog* c){
+    (void)c; AAudit* a = a_audit_default();
+    if (!a) return 1;
+    u64 n = 0, an = 0, bad = 0;
+    return a_audit_verify(a, &n, NULL, &an, &bad) == A_OK ? 1 : 0;
+}

@@ metric array (beside SV_M_LASTERR)
+static const ASvMetric SV_M_AUDIT[] = {
+    { "entries",     sv_read_audit_entries },
+    { "head_lo",     sv_read_audit_head_lo },
+    { "head_hi",     sv_read_audit_head_hi },
+    { "anchors",     sv_read_audit_anchors },
+    { "verify_ok",   sv_read_audit_ok },
+};

@@ A_SV_NVIEWS
-#define A_SV_NVIEWS 4
+#define A_SV_NVIEWS 5

@@ SV_VIEWS (appended after the sys.last_error row)
+    /* w-sec item 70: the periodic digest anchor's render surface — the
+     * head bytes as two u64 grid rows (the sysview grid is u64-only),
+     * the watermark, the anchor count, and the live verify verdict */
+    { "sys.audit_digest", "sys_audit_digest", SV_M_AUDIT, 5 },
```

`catalog.c` also needs `#include "audit.h"` beside its existing includes
at the harvest union. The gate to add to `tests/core/test_sysviews.c` at union
time: register the store's default, append one event, and assert
`select * from sys.audit_digest` shows `entries >= 1` and `verify_ok = 1`.

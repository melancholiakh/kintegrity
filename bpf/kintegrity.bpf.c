// SPDX-License-Identifier: GPL-2.0
// kintegrity.bpf.c — eBPF CO-RE kernel telemetry collector for LKM rootkit detection.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

#define MAX_PROLOGUE_BYTES 32
#define MAX_NAME_LEN       64
#define MAX_SYSCALL_SCAN   512
#define MAX_MODULE_SCAN    256
#define MAX_MOD_TREE_STEPS 4096
#define MAX_PTR_TABLE_SCAN 64

enum anchor_key {
    ANCHOR_STEXT        = 0,
    ANCHOR_SYSCALL_TBL  = 1,
    ANCHOR_MODULES_HEAD = 2,
    ANCHOR_FTRACE_LIST  = 3,
    ANCHOR_VFS_OPS      = 4,
    ANCHOR_LSM_HEADS    = 5,
    ANCHOR_IDT_TABLE    = 6,
    ANCHOR_KPROBE_TBL   = 7,
    ANCHOR_X64_SYSCALL  = 8,
    ANCHOR_SYSCALL_CNT  = 9,
    ANCHOR_CORE_TEXT_0  = 10,
    ANCHOR_X64_SYSCALL_CHUNKS = 18,
    ANCHOR_MOD_TREE     = 19,
};

#define CORE_TEXT_ANCHOR_COUNT 8
#define MAX_X64_SYSCALL_CHUNKS 384
#define MAX_KPROBE_BUCKETS     64
#define MAX_LSM_PER_HEAD       8

enum event_kind {
    EVT_SYSCALL_ENTRY  = 1,
    EVT_MODULE_META    = 2,
    EVT_FTRACE_HOOK    = 3,
    EVT_VFS_OPS        = 4,
    EVT_LSM_HOOK       = 5,
    /* Slot 6 reserved: trace_sys_enter_bpf aggregates counts in telemetry_counters[0] to prevent ringbuf flooding */
    EVT_CORE_TEXT      = 7,
    EVT_IDT_ENTRY      = 8,
    EVT_MODULE_LOAD    = 9,
    EVT_SNAPSHOT_END   = 10,
    EVT_MODULE_AREA    = 11,
};

struct latch_tree_node___k {
    struct rb_node node[2];
} __attribute__((preserve_access_index));

struct mod_tree_node___k {
    struct module *mod;
    struct latch_tree_node___k node;
} __attribute__((preserve_access_index));

struct seqcount___k {
    unsigned int sequence;
} __attribute__((preserve_access_index));

struct seqcount_latch___k {
    struct seqcount___k seqcount;
} __attribute__((preserve_access_index));

struct latch_tree_root___k {
    struct seqcount_latch___k seq;
    struct rb_root tree[2];
} __attribute__((preserve_access_index));

struct mod_tree_root___k {
    struct latch_tree_root___k root;
} __attribute__((preserve_access_index));

/* CO-RE flavor definitions for Linux < 6.4 (core_layout) and >= 6.4 (mem[MOD_TEXT]) build-host portability. */
struct module_layout___old {
    void *base;
    unsigned int size;
} __attribute__((preserve_access_index));

struct module___old {
    struct module_layout___old core_layout;
} __attribute__((preserve_access_index));

enum mod_mem_type___new {
    MOD_TEXT___new = 0,
};

struct module_memory___new {
    void *base;
    unsigned int size;
} __attribute__((preserve_access_index));

struct module___new {
    struct module_memory___new mem[1];
} __attribute__((preserve_access_index));

struct kernel_telemetry_event {
    __u64 timestamp_ns;
    __u32 event_type;
    __u32 index;
    __u64 ptr_addr;
    __u64 aux_addr;
    __u32 flags;
    __u32 pid;
    char  name[MAX_NAME_LEN];
    __u8  prologue[MAX_PROLOGUE_BYTES];
    __u32 snapshot_gen;
    __u32 _reserved;
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20); /* 1 MiB lock-free ring buffer */
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32);
    __type(key, __u32);
    __type(value, __u64);
} kernel_anchors SEC(".maps"); /* Keys defined in enum anchor_key */

#define COUNTER_BPF_CALLS     0
#define COUNTER_ASYNC_DROPPED 1

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} telemetry_counters SEC(".maps");

static __always_inline void record_async_drop(void) {
    __u32 k1 = COUNTER_ASYNC_DROPPED;
    __u64 *cnt = bpf_map_lookup_elem(&telemetry_counters, &k1);
    if (cnt)
        __sync_fetch_and_add(cnt, 1);
}

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} snapshot_gen_map SEC(".maps");

static __always_inline bool is_kernel_ptr(__u64 addr) {
    /* Canonical upper-half virtual address guard supporting 4-level (0xffff), LA57 (0xff), and ARM64 kernels */
    return (addr >> 56) == 0xff;
}

static __always_inline void zero_event_slot(struct kernel_telemetry_event *e) {
    __builtin_memset(e, 0, sizeof(*e));
    e->timestamp_ns = bpf_ktime_get_ns();
}

static __always_inline void emit_ptr_slot(__u32 evt_kind, __u32 idx, __u64 ptr, __u64 aux, __u32 flags, __u32 gen, __u32 *dropped) {
    if (!is_kernel_ptr(ptr))
        return;
    struct kernel_telemetry_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        if (dropped)
            (*dropped)++;
        return;
    }

    zero_event_slot(e);
    e->event_type   = evt_kind;
    e->index        = idx;
    e->ptr_addr     = ptr;
    e->aux_addr     = aux;
    e->flags        = flags;
    e->snapshot_gen = gen;
    bpf_probe_read_kernel(e->prologue, MAX_PROLOGUE_BYTES, (const void *)ptr);
    bpf_ringbuf_submit(e, 0);
}

/* Monitor dynamic kernel module load attempts via tracepoint/module/module_load */
SEC("tp/module/module_load")
int trace_module_load(struct trace_event_raw_module_load *ctx) {
    struct kernel_telemetry_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        record_async_drop();
        return 0;
    }

    zero_event_slot(e);
    e->event_type = EVT_MODULE_LOAD;
    e->pid        = (__u32)(bpf_get_current_pid_tgid() >> 32);
    e->flags      = 1; /* load transition */

    __u32 data_loc = BPF_CORE_READ(ctx, __data_loc_name);
    const void *name_ptr = (const void *)((const char *)ctx + (data_loc & 0xffff));
    bpf_probe_read_kernel_str(e->name, sizeof(e->name), name_ptr);

    bpf_ringbuf_submit(e, 0);
    return 0;
}

/* Track clean kernel module unload events so short-lived legit modules aren't misclassified as DKOM */
SEC("tp/module/module_free")
int trace_module_free(struct trace_event_raw_module_free *ctx) {
    struct kernel_telemetry_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        record_async_drop();
        return 0;
    }

    zero_event_slot(e);
    e->event_type = EVT_MODULE_LOAD;
    e->pid        = (__u32)(bpf_get_current_pid_tgid() >> 32);
    e->flags      = 4; /* clean module unload */

    __u32 data_loc = BPF_CORE_READ(ctx, __data_loc_name);
    const void *name_ptr = (const void *)((const char *)ctx + (data_loc & 0xffff));
    bpf_probe_read_kernel_str(e->name, sizeof(e->name), name_ptr);

    bpf_ringbuf_submit(e, 0);
    return 0;
}

/* Count sys_bpf() calls in per-CPU array without flooding the ring buffer on syscall-heavy workloads */
SEC("tp/syscalls/sys_enter_bpf")
int trace_sys_enter_bpf(struct trace_event_raw_sys_enter *ctx) {
    __u32 k0 = COUNTER_BPF_CALLS;
    __u64 *cnt = bpf_map_lookup_elem(&telemetry_counters, &k0);
    if (cnt)
        __sync_fetch_and_add(cnt, 1);
    return 0;
}

/* LSM hook checking integrity before module loading from file descriptor */
SEC("lsm/kernel_load_data")
int BPF_PROG(audit_kernel_load_data, enum kernel_load_data_id id, bool contents) {
    if (id != LOADING_MODULE)
        return 0;

    struct kernel_telemetry_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        record_async_drop();
        return 0;
    }

    zero_event_slot(e);
    e->event_type = EVT_MODULE_LOAD;
    e->pid        = (__u32)(bpf_get_current_pid_tgid() >> 32);
    e->flags      = contents ? 2 : 3;
    bpf_get_current_comm(e->name, sizeof(e->name));

    bpf_ringbuf_submit(e, 0);
    return 0;
}

struct ptr_scan_ctx {
    __u64 table_base;
    __u32 evt_kind;
    __u32 max_bound;
    __u32 gen;
    __u32 dropped;
};

static long scan_ptr_cb(__u32 i, void *ctx_ptr) {
    struct ptr_scan_ctx *ctx = (struct ptr_scan_ctx *)ctx_ptr;
    if (i >= ctx->max_bound)
        return 1;

    __u64 ptr = 0;
    if (bpf_probe_read_kernel(&ptr, sizeof(ptr),
                              (const void *)(ctx->table_base + ((__u64)i * sizeof(__u64)))) != 0)
        return 1;

    emit_ptr_slot(ctx->evt_kind, i, ptr, ctx->table_base, 0, ctx->gen, &ctx->dropped);
    return 0;
}

static __always_inline void scan_ptr_plane(__u32 anchor, __u32 evt_kind, __u32 max_bound, __u32 gen, __u32 *dropped) {
    __u64 *base = bpf_map_lookup_elem(&kernel_anchors, &anchor);
    if (!base || !is_kernel_ptr(*base))
        return;

    struct ptr_scan_ctx sctx = {
        .table_base = *base,
        .evt_kind   = evt_kind,
        .max_bound  = max_bound,
        .gen        = gen,
        .dropped    = 0,
    };
    bpf_loop(MAX_SYSCALL_SCAN, scan_ptr_cb, &sctx, 0);
    if (dropped)
        *dropped += sctx.dropped;
}

static __always_inline void read_module_text_mem(
    const struct module *mod,
    __u64 *text_base,
    __u32 *text_size
) {
    __u64 base = 0;
    __u32 size = 0;
    const struct module___new *mod_new = (const struct module___new *)mod;
    if (bpf_core_field_exists(mod_new->mem)) {
        __u32 mod_text_idx = 0;
        if (bpf_core_enum_value_exists(enum mod_mem_type___new, MOD_TEXT___new))
            mod_text_idx = (__u32)bpf_core_enum_value(enum mod_mem_type___new, MOD_TEXT___new);
        if (mod_text_idx == 0) {
            base = (__u64)BPF_CORE_READ(mod_new, mem[0].base);
            size = (__u32)BPF_CORE_READ(mod_new, mem[0].size);
        } else {
            const void *mem_slot = (const char *)mod_new
                + bpf_core_field_offset(struct module___new, mem)
                + ((__u64)mod_text_idx * bpf_core_type_size(struct module_memory___new));
            const struct module_memory___new *mm = (const struct module_memory___new *)mem_slot;
            base = (__u64)BPF_CORE_READ(mm, base);
            size = (__u32)BPF_CORE_READ(mm, size);
        }
    } else {
        const struct module___old *mod_old = (const struct module___old *)mod;
        base = (__u64)BPF_CORE_READ(mod_old, core_layout.base);
        size = (__u32)BPF_CORE_READ(mod_old, core_layout.size);
    }
    *text_base = base;
    *text_size = size;
}

static __always_inline void scan_modules_plane(__u32 max_bound, __u32 gen, __u32 *dropped) {
    __u32 anchor = ANCHOR_MODULES_HEAD;
    __u64 *head = bpf_map_lookup_elem(&kernel_anchors, &anchor);
    if (!head || !is_kernel_ptr(*head))
        return;

    __u64 head_addr = *head;
    const struct list_head *lh_head = (const struct list_head *)head_addr;
    __u64 curr = (__u64)BPF_CORE_READ(lh_head, next);
    __u32 list_off = bpf_core_field_offset(struct module, list);

    __u32 scanned = 0;
    for (__u32 i = 0; i < MAX_MODULE_SCAN; i++) {
        if (i >= max_bound || !is_kernel_ptr(curr) || curr == head_addr)
            break;

        const struct list_head *lh = (const struct list_head *)curr;
        __u64 next_ptr = (__u64)BPF_CORE_READ(lh, next);
        const struct module *mod = (const struct module *)((const char *)curr - list_off);

        struct kernel_telemetry_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
        if (!e) {
            if (dropped)
                (*dropped)++;
            break;
        }

        zero_event_slot(e);
        e->event_type   = EVT_MODULE_META;
        e->index        = i;
        e->aux_addr     = (__u64)mod;
        e->flags        = 4; /* active list traversal */
        e->snapshot_gen = gen;
        bpf_core_read_str(e->name, sizeof(e->name), &mod->name);

        __u64 text_base = 0;
        __u32 text_size = 0;
        read_module_text_mem(mod, &text_base, &text_size);
        e->ptr_addr = text_base;
        e->pid      = text_size; /* Exact MOD_TEXT size for Linux >= 6.4 non-overlapping ModuleRange bounds */
        bpf_ringbuf_submit(e, 0);
        curr = next_ptr;
        scanned++;
    }
    if (scanned == MAX_MODULE_SCAN && is_kernel_ptr(curr) && curr != head_addr) {
        if (dropped)
            (*dropped)++;
    }
}

struct mod_tree_walk_ctx {
    __u64 curr;
    __u64 prev;
    __u32 gen;
    __u32 dropped;
    __u32 mtn_node_off;
    __u32 emitted;
};

static long mod_tree_walk_cb(__u32 idx, void *data) {
    if (!bpf_core_type_exists(struct mod_tree_node___k))
        return 1;
    struct mod_tree_walk_ctx *ctx = (struct mod_tree_walk_ctx *)data;
    __u64 curr = ctx->curr;
    if (!is_kernel_ptr(curr))
        return 1;

    const struct rb_node *rb = (const struct rb_node *)curr;
    __u64 left = (__u64)BPF_CORE_READ(rb, rb_left);
    __u64 right = (__u64)BPF_CORE_READ(rb, rb_right);
    __u64 pc = (__u64)BPF_CORE_READ(rb, __rb_parent_color);
    __u64 parent = pc & ~3ULL;

    __u64 prev = ctx->prev;
    if (is_kernel_ptr(right) && prev == right) {
        ctx->prev = curr;
        ctx->curr = parent;
        return 0;
    }

    if (!(is_kernel_ptr(left) && prev == left)) {
        if (is_kernel_ptr(left)) {
            ctx->prev = curr;
            ctx->curr = left;
            return 0;
        }
    }

    /* Visit curr */
    const struct mod_tree_node___k *mtn =
        (const struct mod_tree_node___k *)((const char *)curr - ctx->mtn_node_off);
    __u64 mod_ptr = (__u64)BPF_CORE_READ(mtn, mod);
    if (is_kernel_ptr(mod_ptr)) {
        const struct module *mod = (const struct module *)mod_ptr;
        bool is_live = true;
        if (bpf_core_field_exists(mod->state)) {
            is_live = (BPF_CORE_READ(mod, state) == MODULE_STATE_LIVE);
        }
        if (is_live) {
            struct kernel_telemetry_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
            if (!e) {
                ctx->dropped++;
                return 1;
            }
            zero_event_slot(e);
            e->event_type   = EVT_MODULE_AREA;
            e->index        = ctx->emitted++;
            e->aux_addr     = mod_ptr;
            e->flags        = 8; /* mod_tree traversal for preloaded hidden LKMs */
            e->snapshot_gen = ctx->gen;
            bpf_core_read_str(e->name, sizeof(e->name), &mod->name);

            __u64 text_base = 0;
            __u32 text_size = 0;
            read_module_text_mem(mod, &text_base, &text_size);
            e->ptr_addr = text_base;
            e->pid      = text_size;
            bpf_ringbuf_submit(e, 0);
        }
    }

    if (is_kernel_ptr(right)) {
        ctx->prev = curr;
        ctx->curr = right;
        return 0;
    }
    ctx->prev = curr;
    ctx->curr = parent;
    return 0;
}

static __always_inline void scan_mod_tree_plane(__u32 gen, __u32 *dropped) {
    if (!bpf_core_type_exists(struct mod_tree_root___k) ||
        !bpf_core_type_exists(struct mod_tree_node___k))
        return;
    __u32 anchor = ANCHOR_MOD_TREE;
    __u64 *tree_addr = bpf_map_lookup_elem(&kernel_anchors, &anchor);
    if (!tree_addr || !is_kernel_ptr(*tree_addr))
        return;

    const struct mod_tree_root___k *mtr = (const struct mod_tree_root___k *)(*tree_addr);
    bool has_seq = bpf_core_field_exists(mtr->root.seq.seqcount.sequence);
    __u32 seq1 = 0;
    if (has_seq)
        seq1 = BPF_CORE_READ(mtr, root.seq.seqcount.sequence);
    __u32 tree_idx = seq1 & 1U;
    __u64 root_rb = tree_idx
        ? (__u64)BPF_CORE_READ(mtr, root.tree[1].rb_node)
        : (__u64)BPF_CORE_READ(mtr, root.tree[0].rb_node);
    if (!is_kernel_ptr(root_rb))
        return;

    __u32 base_off = bpf_core_field_offset(struct mod_tree_node___k, node)
                   + bpf_core_field_offset(struct latch_tree_node___k, node);
    __u32 mtn_node_off = base_off + (tree_idx ? bpf_core_type_size(struct rb_node) : 0U);

    struct mod_tree_walk_ctx ctx = {
        .curr = root_rb,
        .prev = 0,
        .gen = gen,
        .dropped = 0,
        .mtn_node_off = mtn_node_off,
        .emitted = 0,
    };
    bpf_loop(MAX_MOD_TREE_STEPS, mod_tree_walk_cb, &ctx, 0);
    if (has_seq) {
        __u32 seq2 = BPF_CORE_READ(mtr, root.seq.seqcount.sequence);
        if (seq2 != seq1 && ctx.dropped == 0)
            ctx.dropped++;
    }
    if (is_kernel_ptr(ctx.curr) && ctx.dropped == 0)
        ctx.dropped++;
    if (dropped && ctx.dropped)
        *dropped += ctx.dropped;
}

static __always_inline void scan_ftrace_plane(__u32 max_bound, __u32 gen, __u32 *dropped) {
    __u32 anchor = ANCHOR_FTRACE_LIST;
    __u64 *head = bpf_map_lookup_elem(&kernel_anchors, &anchor);
    if (!head || !is_kernel_ptr(*head))
        return;

    __u64 ops_ptr = 0;
    if (bpf_probe_read_kernel(&ops_ptr, sizeof(ops_ptr), (const void *)(*head)) != 0)
        return;

    for (__u32 i = 0; i < MAX_PTR_TABLE_SCAN; i++) {
        if (i >= max_bound || !is_kernel_ptr(ops_ptr))
            break;

        const struct ftrace_ops *ops = (const struct ftrace_ops *)ops_ptr;
        __u64 func_ptr = (__u64)BPF_CORE_READ(ops, func);
        __u32 flags    = (__u32)BPF_CORE_READ(ops, flags);
        __u64 next_ops = (__u64)BPF_CORE_READ(ops, next);

        emit_ptr_slot(EVT_FTRACE_HOOK, i, func_ptr, ops_ptr, flags, gen, dropped);
        if (next_ops == ops_ptr)
            break;
        ops_ptr = next_ops;
    }
}

static __always_inline void scan_vfs_file_ops(__u32 gen, __u32 *dropped) {
    __u32 anchor = ANCHOR_VFS_OPS;
    __u64 *addr = bpf_map_lookup_elem(&kernel_anchors, &anchor);
    if (!addr || !is_kernel_ptr(*addr))
        return;

    const struct file_operations *fops = (const struct file_operations *)(*addr);
    emit_ptr_slot(EVT_VFS_OPS, 0,  (__u64)BPF_CORE_READ(fops, llseek),         *addr, 0, gen, dropped);
    emit_ptr_slot(EVT_VFS_OPS, 1,  (__u64)BPF_CORE_READ(fops, read),           *addr, 0, gen, dropped);
    emit_ptr_slot(EVT_VFS_OPS, 2,  (__u64)BPF_CORE_READ(fops, write),          *addr, 0, gen, dropped);
    emit_ptr_slot(EVT_VFS_OPS, 3,  (__u64)BPF_CORE_READ(fops, read_iter),      *addr, 0, gen, dropped);
    emit_ptr_slot(EVT_VFS_OPS, 4,  (__u64)BPF_CORE_READ(fops, write_iter),     *addr, 0, gen, dropped);
    emit_ptr_slot(EVT_VFS_OPS, 5,  (__u64)BPF_CORE_READ(fops, iterate_shared), *addr, 0, gen, dropped);
    emit_ptr_slot(EVT_VFS_OPS, 6,  (__u64)BPF_CORE_READ(fops, poll),           *addr, 0, gen, dropped);
    emit_ptr_slot(EVT_VFS_OPS, 7,  (__u64)BPF_CORE_READ(fops, unlocked_ioctl), *addr, 0, gen, dropped);
    emit_ptr_slot(EVT_VFS_OPS, 8,  (__u64)BPF_CORE_READ(fops, mmap),           *addr, 0, gen, dropped);
    emit_ptr_slot(EVT_VFS_OPS, 9,  (__u64)BPF_CORE_READ(fops, open),           *addr, 0, gen, dropped);
    emit_ptr_slot(EVT_VFS_OPS, 10, (__u64)BPF_CORE_READ(fops, release),        *addr, 0, gen, dropped);
    emit_ptr_slot(EVT_VFS_OPS, 11, (__u64)BPF_CORE_READ(fops, fsync),          *addr, 0, gen, dropped);
}

static __always_inline void scan_lsm_hlist(const struct hlist_head *head, __u32 base_idx, __u32 gen, __u32 *dropped) {
    struct hlist_node *curr = BPF_CORE_READ(head, first);
    __u32 list_off = bpf_core_field_offset(struct security_hook_list, list);

    for (__u32 i = 0; i < MAX_LSM_PER_HEAD; i++) {
        if (!is_kernel_ptr((__u64)curr))
            break;

        const struct security_hook_list *hl =
            (const struct security_hook_list *)((const char *)curr - list_off);
        /* All function pointers in union security_list_options share offset 0;
         * reading &hl->hook catches inline patches and foreign pointers uniformly across LSM hook lists.
         */
        __u64 handler_ptr = (__u64)BPF_CORE_READ(hl, hook.bprm_check_security);
        emit_ptr_slot(EVT_LSM_HOOK, base_idx + i, handler_ptr, (__u64)hl, 0, gen, dropped);

        curr = BPF_CORE_READ(curr, next);
    }
}

static __always_inline void scan_lsm_plane(__u32 gen, __u32 *dropped) {
    __u32 anchor = ANCHOR_LSM_HEADS;
    __u64 *addr = bpf_map_lookup_elem(&kernel_anchors, &anchor);
    if (!addr || !is_kernel_ptr(*addr))
        return;

    const struct security_hook_heads *heads = (const struct security_hook_heads *)(*addr);
    scan_lsm_hlist(&heads->bprm_check_security, 0,  gen, dropped);
    scan_lsm_hlist(&heads->inode_permission,    10, gen, dropped);
    scan_lsm_hlist(&heads->file_open,           20, gen, dropped);
    scan_lsm_hlist(&heads->task_alloc,          30, gen, dropped);
    scan_lsm_hlist(&heads->kernel_load_data,    40, gen, dropped);
    scan_lsm_hlist(&heads->bpf,                 50, gen, dropped);
}

#if defined(__TARGET_ARCH_x86)
struct x64_scan_ctx {
    __u64 base;
    __u32 max_chunks;
    __u32 gen;
    __u32 dropped;
};

static long scan_x64_syscall_cb(__u32 idx, void *ctx_ptr) {
    struct x64_scan_ctx *ctx = (struct x64_scan_ctx *)ctx_ptr;
    if (idx >= ctx->max_chunks)
        return 1;
    emit_ptr_slot(EVT_CORE_TEXT, 10 + idx, ctx->base + ((__u64)idx * MAX_PROLOGUE_BYTES), ctx->base, 1, ctx->gen, &ctx->dropped);
    return 0;
}
#endif

static __always_inline void scan_core_text_plane(__u32 gen, __u32 *dropped) {
    for (__u32 i = 0; i < CORE_TEXT_ANCHOR_COUNT; i++) {
        __u32 key = ANCHOR_CORE_TEXT_0 + i;
        __u64 *addr = bpf_map_lookup_elem(&kernel_anchors, &key);
        if (!addr || !is_kernel_ptr(*addr))
            continue;
        emit_ptr_slot(EVT_CORE_TEXT, i, *addr, *addr, 0, gen, dropped);
    }

#if defined(__TARGET_ARCH_x86)
    __u32 x64_key = ANCHOR_X64_SYSCALL;
    __u64 *x64_base = bpf_map_lookup_elem(&kernel_anchors, &x64_key);
    if (x64_base && is_kernel_ptr(*x64_base)) {
        __u32 chunk_bound = MAX_X64_SYSCALL_CHUNKS;
        __u32 chk_key = ANCHOR_X64_SYSCALL_CHUNKS;
        __u64 *chk_val = bpf_map_lookup_elem(&kernel_anchors, &chk_key);
        if (chk_val && *chk_val > 0 && *chk_val <= MAX_X64_SYSCALL_CHUNKS)
            chunk_bound = (__u32)(*chk_val);
        struct x64_scan_ctx sctx = { .base = *x64_base, .max_chunks = chunk_bound, .gen = gen, .dropped = 0 };
        bpf_loop(chunk_bound, scan_x64_syscall_cb, &sctx, 0);
        if (dropped)
            *dropped += sctx.dropped;
    }
#endif
}

static __always_inline void scan_idt_plane(__u32 gen, __u32 *dropped) {
#if defined(__TARGET_ARCH_x86)
    __u32 anchor = ANCHOR_IDT_TABLE;
    __u64 *base = bpf_map_lookup_elem(&kernel_anchors, &anchor);
    if (!base || !is_kernel_ptr(*base))
        return;

    const gate_desc *idt = (const gate_desc *)(*base);
    /* Scan active x86_64 CPU exception vectors 0..21 and #VC (29); 22..28,30,31 point to .init.text early_idt_handler_array. */
    for (__u32 i = 0; i < 32; i++) {
        if (i >= 22 && i != 29)
            continue;
        gate_desc desc = {};
        if (bpf_probe_read_kernel(&desc, sizeof(desc), &idt[i]) != 0)
            break;
        __u64 handler = ((__u64)desc.offset_high << 32) |
                        ((__u64)desc.offset_middle << 16) |
                        (__u64)desc.offset_low;
        emit_ptr_slot(EVT_IDT_ENTRY, i, handler, *base, 0, gen, dropped);
    }
    gate_desc desc80 = {};
    if (bpf_probe_read_kernel(&desc80, sizeof(desc80), &idt[0x80]) == 0) {
        __u64 handler80 = ((__u64)desc80.offset_high << 32) |
                          ((__u64)desc80.offset_middle << 16) |
                          (__u64)desc80.offset_low;
        emit_ptr_slot(EVT_IDT_ENTRY, 0x80, handler80, *base, 0, gen, dropped);
    }
#endif
}

static __always_inline void scan_kprobe_plane(__u32 gen, __u32 *dropped) {
    __u32 anchor = ANCHOR_KPROBE_TBL;
    __u64 *base = bpf_map_lookup_elem(&kernel_anchors, &anchor);
    if (!base || !is_kernel_ptr(*base))
        return;

    const struct hlist_head *buckets = (const struct hlist_head *)(*base);
    __u32 hlist_off = bpf_core_field_offset(struct kprobe, hlist);
    __u32 list_off  = bpf_core_field_offset(struct kprobe, list);

    for (__u32 b = 0; b < MAX_KPROBE_BUCKETS; b++) {
        struct hlist_node *curr = BPF_CORE_READ(&buckets[b], first);
        for (__u32 step = 0; step < 4; step++) {
            if (!is_kernel_ptr((__u64)curr))
                break;
            const struct kprobe *kp = (const struct kprobe *)((const char *)curr - hlist_off);
            __u64 pre_handler  = (__u64)BPF_CORE_READ(kp, pre_handler);
            __u64 post_handler = (__u64)BPF_CORE_READ(kp, post_handler);
            __u64 target_addr  = (__u64)BPF_CORE_READ(kp, addr);

            __u64 list_head_addr = (__u64)kp + list_off;
            __u64 sub_curr = (__u64)BPF_CORE_READ(kp, list.next);
            if (!is_kernel_ptr(sub_curr) || sub_curr == list_head_addr) {
                __u64 probe_ptr = pre_handler;
                if (!is_kernel_ptr(probe_ptr))
                    probe_ptr = is_kernel_ptr(post_handler) ? post_handler : target_addr;
                emit_ptr_slot(EVT_FTRACE_HOOK, 1000 + b * 4 + step, probe_ptr, target_addr, 1, gen, dropped);
            } else {
                // aggr_kprobe container: walk up to 4 aggregated kprobes attached via kp->list.
                for (__u32 sub = 0; sub < 4; sub++) {
                    if (!is_kernel_ptr(sub_curr) || sub_curr == list_head_addr)
                        break;
                    const struct kprobe *ap = (const struct kprobe *)((const char *)sub_curr - list_off);
                    __u64 a_pre  = (__u64)BPF_CORE_READ(ap, pre_handler);
                    __u64 a_post = (__u64)BPF_CORE_READ(ap, post_handler);
                    __u64 a_tgt  = (__u64)BPF_CORE_READ(ap, addr);
                    if (!is_kernel_ptr(a_tgt))
                        a_tgt = target_addr;
                    __u64 a_ptr = a_pre;
                    if (!is_kernel_ptr(a_ptr))
                        a_ptr = is_kernel_ptr(a_post) ? a_post : a_tgt;
                    emit_ptr_slot(EVT_FTRACE_HOOK, 1000 + (b * 4 + step) * 4 + sub, a_ptr, a_tgt, 1, gen, dropped);
                    sub_curr = (__u64)BPF_CORE_READ(ap, list.next);
                }
            }
            curr = BPF_CORE_READ(curr, next);
        }
    }
}

/* Periodic snapshot across all kernel integrity planes via bpf_prog_test_run */
SEC("syscall")
int collect_kernel_snapshot(void *ctx) {
    __u32 gen_key = 0;
    __u32 gen = 0;
    __u32 dropped = 0;
    __u32 *gen_val = bpf_map_lookup_elem(&snapshot_gen_map, &gen_key);
    if (gen_val)
        gen = *gen_val;

    __u32 syscall_bound = 384;
    __u32 cnt_key = ANCHOR_SYSCALL_CNT;
    __u64 *cnt_val = bpf_map_lookup_elem(&kernel_anchors, &cnt_key);
    if (cnt_val && *cnt_val > 0 && *cnt_val <= MAX_SYSCALL_SCAN)
        syscall_bound = (__u32)(*cnt_val);

    scan_core_text_plane(gen, &dropped);
    scan_ptr_plane(ANCHOR_SYSCALL_TBL, EVT_SYSCALL_ENTRY, syscall_bound, gen, &dropped);
    scan_idt_plane(gen, &dropped);
    scan_modules_plane(MAX_MODULE_SCAN, gen, &dropped);
    __u64 mod_scan_end_ns = bpf_ktime_get_ns();
    scan_mod_tree_plane(gen, &dropped);
    scan_ftrace_plane(MAX_PTR_TABLE_SCAN, gen, &dropped);
    scan_kprobe_plane(gen, &dropped);
    scan_vfs_file_ops(gen, &dropped);
    scan_lsm_plane(gen, &dropped);

    struct kernel_telemetry_event *done = bpf_ringbuf_reserve(&events, sizeof(*done), 0);
    if (done) {
        zero_event_slot(done);
        done->event_type   = EVT_SNAPSHOT_END;
        done->aux_addr     = mod_scan_end_ns;
        done->flags        = dropped;
        done->snapshot_gen = gen;
        bpf_ringbuf_submit(done, 0);
    }
    return 0;
}

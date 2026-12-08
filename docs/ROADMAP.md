# khttpd 開發路線（正確性修正之後）

目標：每一項功能都要 **正確、講得出為什麼、有數據**。順序原則：先有乾淨 baseline，再加功能；每個功能先寫「要量什麼」再寫程式。

標註：`[Spec/Doc]` 規格或原始碼、`[Engineering Principle]`、`[Empirical]`、`[Inference]`（待驗證）。

## 總覽

| Phase | 項目 | 依賴正確性修正合併？ | 面試價值 | 狀態 |
|---|---|---|---|---|
| 2 | 移除 hot-path `pr_info`；E0–E4 baseline | 否 | 高：能講「我撤回了自己的錯誤數字」 | pr_info 已移除；腳本完成，待真機執行 |
| 3 | bound vs unbound CMWQ（E5） | 是（`main.c` 的 WQ flag） | 高：CMWQ 本來就是主軸 | 腳本完成；`wq_unbound` 參數待加 |
| 4 | Ftrace/eBPF 瓶頸分析 → picohttpparser 決策 | 否（只讀） | 高：用數據做取捨 | 腳本完成 |
| 5 | idle connection timeout | 是（worker loop） | 中高：context 規則（softirq 不能睡） | 設計待定（見下方決策） |
| 6 | 縮小 `daemon_list` 鎖 / RCU | 是 | 高，若有量測支撐 | 先量 contention |
| 7 | sysfs：統計 + 可熱更新設定 | 是（`main.c`） | 中：配 RCU 才有份量 | 設計完成 |
| 8 | gzip（kernel crypto `acomp`） | 是（response 路徑） | 中 | 設計完成 |
| 9 | network namespace | 是 | 低 | 最後再說 |

正確性修正（path traversal、`full_path` 截斷、Connection/keep-alive、`kthread_run` 失敗路徑、WQ flag、HTTP/1.0 不得用 chunked）由另一條工作線處理，本路線不重做。

## 最終檔案結構（規劃）

```
main.c               模組參數、init/exit；加 wq_unbound、idle_timeout_ms
http_server.c/.h     accept daemon、worker、回應；idle timeout、統計計數點
mime_type.c/.h       (phase 2 已清掉 pr_info)
khttpd_sysfs.c/.h    (新) /sys/kernel/khttpd/：stats、doc_root、idle_timeout_ms
khttpd_stats.h       (新) per-CPU 計數器
khttpd_config.c/.h   (新) RCU 保護的執行期設定（doc_root 等）
compress.c/.h        (新) acomp deflate + gzip 外框
docs/ROADMAP.md      本文件
docs/BENCHMARK.md    E0–E5 實驗規程
scripts/bench/       實驗腳本（已完成）
scripts/trace/       bpftrace / ftrace 腳本（已完成）
```

## Phase 2：乾淨 baseline

- **已完成**：`mime_type.c` 每個檔案請求 4 次 `pr_info`，已移除（commit `34a785d`）。
- **待執行**：E0（雜訊底線）、E1（kthread vs CMWQ）、E2（機制）、E3（worker 分段）、E4（pr_info 成本）。細節見 `docs/BENCHMARK.md`。
- 關鍵發現 `[Empirical: git diff]`：`origin/kthread_test` 與 `origin/CMWQ_test` 只差 CMWQ 那個 commit，因此可以做**單一變因**的 A/B；但兩者都有 hot-path `pr_info`，且 CMWQ_test 每條連線漏一個 `http_request`。`scripts/bench/variants/*.patch` 已修掉這兩點。
- 原本計畫用 `ktime_get_ns()` 在模組內打點；改成用 bpftrace 從外部量（`worker_phases.bt`），**模組程式碼不需要為了量測而改**，也不會和正確性修正衝突。

## Phase 3：bound vs unbound workqueue

設計（正確性修正合併後加在 `main.c`）：

```c
static bool wq_unbound;
module_param(wq_unbound, bool, 0444);
MODULE_PARM_DESC(wq_unbound, "Use an unbound workqueue (default: per-cpu)");
...
unsigned int flags = wq_unbound ? WQ_UNBOUND : KHTTPD_WQ_PERCPU;
khttpd_wq = alloc_workqueue(MODULE_NAME, flags, 0);
```

`KHTTPD_WQ_PERCPU` 沿用正確性修正串定義的版本 gate（`WQ_PERCPU` 自 6.17 起存在；7.2 起兩者都不設會 `WARN_ONCE`）。

假說 `[Spec/Doc: __queue_work()]` + `[Inference]`：只有一個 daemon 在排工作，per-cpu 模式下 work 都落在 daemon 所在 CPU；unbound 會分散。實驗矩陣與要看的指標見 BENCHMARK.md E5。

## Phase 4：瓶頸分析 → picohttpparser 決策

工具已備：`worker_phases.bt`（分段直方圖與總量）、`ftrace_worker.sh`（一次請求的呼叫樹）。

決策規則：parse 佔 worker on-CPU 時間 < 10% → 不換；否則在 E0 規程下實作 scalar 版 picohttpparser 再量。`[Spec/Doc]` SSE4.2 路徑需 `kernel_fpu_begin/end`，不適用；且它是「整包 buffer 重解析」模型，跟 http_parser 的串流 callback 模型不同，`on_url` 跨 recv 的處理要重寫。

## Phase 5：idle connection timeout（需要你決定）

現況：worker 阻塞在 `kernel_recvmsg()`，閒置連線會永遠佔一個 kworker（且 per-cpu pool 的 concurrency management 會因為它睡著而另開 worker）。

| 方案 | 做法 | 優點 | 代價 |
|---|---|---|---|
| A. `sk_rcvtimeo` | accept 後設 `sock->sk->sk_rcvtimeo`；`kernel_recvmsg()` 逾時回 `-EAGAIN` 就關連線 | 幾行、零額外物件、沒有 race | 不是「timer」，故事較短 |
| B. per-connection `timer_list` | 每次收到資料 `mod_timer()`；到期就關 socket | 符合原 roadmap 字面 | **timer callback 在 softirq context，不能呼叫會睡的 `kernel_sock_shutdown()`**（它會 `lock_sock()`），必須再轉交 work → 其實就是 `delayed_work`；還要處理 timer 與 worker 結束的 race（`timer_delete_sync()`，6.16 起 `from_timer()` 改名 `timer_container_of()`） |
| C. 單一 reaper `delayed_work` | 每條連線記 `last_active`（jiffies）；reaper 每秒掃 `daemon_list`，逾時的 `kernel_sock_shutdown()` | 一個 timer 管全部、可在 sysfs 調參；能講 timer wheel / 粗粒度計時的取捨 | O(N) 掃描、要持鎖 |

建議：**A 作為正確的 idle timeout，加上 C 作為「timer-based」的展示與 sysfs 可調參數**。B 在面試裡最有價值的部分是「為什麼不能在 timer callback 裡關 socket」，這一點不實作也能講清楚。

## Phase 6：鎖與 RCU（先量再改）

現況：每條連線 `create_work()` 與 worker 結束時各拿一次 `daemon_list_lock`（mutex）；遍歷只發生在 rmmod。

`[Engineering Principle]`：RCU 加速的是**讀端**；這裡的熱路徑全是**寫端**（add/del），讀端（rmmod 時遍歷）一年發生一次。直接把它改成 RCU 不會變快，寫端仍需要鎖。

計畫：
1. 先量：`perf lock contention -ab`（或 `lock:contention_begin/end` tracepoint）在 c=1024 下看 `daemon_list_lock` 等待時間。
2. 若 contention 可忽略 → 結論寫進文件，不改（這本身就是好答案）。
3. 若顯著 → 依序考慮：mutex 換 spinlock（臨界區不睡）→ per-CPU 串列（記錄 owner CPU，del 時鎖對應串列）。
4. **RCU 真正適合的地方是 Phase 7 的執行期設定**（讀多寫極少）：worker 每請求讀 `doc_root`，sysfs 偶爾改它。用 `rcu_dereference()` 讀、`rcu_assign_pointer()` + `kfree_rcu()` 換。這是教科書級的 RCU 用法，比硬套在 `daemon_list` 上有說服力。

## Phase 7：sysfs 介面

注意：`module_param(..., 0644)` 本身就已經是 `/sys/module/khttpd/parameters/` 下的 sysfs 介面。值得做的是它做不到的：

- `/sys/kernel/khttpd/stats`（唯讀）：`active_conns`、`total_conns`、`bytes_sent`、各狀態碼次數。用 per-CPU 計數器（`this_cpu_inc()`），讀時加總，避免熱路徑上的共享 cacheline。
- `/sys/kernel/khttpd/doc_root`（讀寫）：RCU 保護，見 Phase 6。PR #1 已把 `doc_root` 在 init 時解析成 `struct path`（`daemon_list.root`），所以熱更新是「換一個 `struct path` 物件」：新路徑 `kern_path()` + `S_ISDIR` 驗證 → `rcu_assign_pointer()` → `synchronize_rcu()` → `path_put()` 舊的。**注意 `path_put()` 可能睡眠，不能放在 `call_rcu()`/`kfree_rcu()` 的 callback（softirq context）裡**；sysfs store 本身可睡，直接 `synchronize_rcu()` 即可。worker 端若要在 `rcu_read_lock()` 外使用該路徑（`vfs_path_lookup()` 會睡），要在讀端臨界區內 `path_get()` 拿參考再出來。這個「RCU 讀端不能睡 → 拿 refcount 延長生命週期」的模式就是面試會追問的點。
- `/sys/kernel/khttpd/idle_timeout_ms`（讀寫）：`READ_ONCE/WRITE_ONCE` 即可。

實作：`kobject_create_and_add("khttpd", kernel_kobj)` + `sysfs_create_group()`；exit 時先移除 sysfs 再停 server，避免回呼碰到已釋放的狀態。

## Phase 8：HTTP 壓縮

`[Spec/Doc: Crypto update for 6.15]` 舊的 `crypto_comp`（`crypto_alloc_comp()`）已在 6.15 移除，必須用 `acomp`：`crypto_alloc_acomp("deflate", 0, 0)` + `acomp_request_set_src_nondma()/set_dst_nondma()` + `crypto_acomp_compress()`。

`[Spec/Doc: crypto/deflate.c]` kernel 的 "deflate" 產生 **raw deflate**、window 只有 2^11（`DEFLATE_DEF_WINBITS 11`）。所以：
- 回應用 `Content-Encoding: gzip`，自己補 10-byte gzip header 與 `crc32_le()` + ISIZE trailer（`deflate` 編碼要的是 zlib 外框，瀏覽器歷史上處理不一致，避開）。
- 壓縮率會比 userspace gzip 差（小 window），要寫明。
- 需要解析 `Accept-Encoding`：目前 header callback 是空的，要補。
- 只壓縮文字類 MIME、且檔案 ≤ 上限（如 256 KB，一次性 buffer）；acomp 不是串流介面，大檔仍走原本 chunked。

量測：在 loopback 上壓縮只會**降低**吞吐量（多花 CPU、省下的頻寬在 loopback 不值錢）。正確的實驗是用 `tc qdisc ... netem rate 10mbit` 限頻寬，比較傳輸位元組與完成時間。

## Phase 9：network namespace（最低優先）

方向：用 `pernet_operations` 讓每個 netns 有自己的 listen socket，或至少把 `sock_create()` 換成 `sock_create_kern(&init_net, ...)`（目前用的是 user socket 版本，會走 LSM 檢查並綁在 insmod 當下行程的 netns）。後者是小的正確性改善，可以在 Phase 3 順手做。

## 與正確性修正的協調

- 本分支目前只改 `mime_type.c` 與新增 `docs/`、`scripts/bench/`、`scripts/trace/`，不碰 `http_server.c`、`main.c`。
- 正確性修正（PR #1）合併後，本分支 rebase，依序做 Phase 3 → 5 → 7（含 6 的 RCU 設定）→ 8。

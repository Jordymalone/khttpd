# khttpd 效能實驗規程（E0–E5）

本文件定義每個效能宣稱背後的實驗。原則只有一條：**沒有乾淨 baseline、沒有重複次數與信賴區間的數字，不寫進 README 或履歷。**

標註：`[Spec/Doc]` 規格或原始碼、`[Engineering Principle]` 工程原則、`[Empirical]` 量測、`[Inference]` 推論（待驗證）。

## 檔案結構

```
scripts/bench/
  common.sh              共用設定：port、CPU pinning、環境紀錄、載入/卸載模組
  build_variants.sh      建出 E1/E4 要比較的四個 .ko 到 build/ko/
  variants/
    v0-kthread.patch     kthread_test 去掉 hot-path pr_info
    v1-cmwq.patch        CMWQ_test 去掉 pr_info + 回補 92e2a4a / bea4caa
  run_htstress.sh        對一個 .ko 重複 N 次 htstress，寫 CSV（可選 perf stat / mpstat）
  matrix_wq.sh           E5：bound vs unbound × concurrency 矩陣
  summarize.py           中位數、IQR、CV、對 baseline 的比值與 bootstrap 95% CI
scripts/trace/
  dispatch_cost.bt       E2：accept daemon 處理一條連線花多久、其中多少 off-CPU
  queue_latency.bt       E2/E5：accept 之後多久才有 worker 碰到這個 socket；工作跑在哪顆 CPU
  worker_phases.bt       E3：worker 時間拆成 recv / parse / path / open / read / send
  ftrace_worker.sh       E3：一次請求的 function_graph 呼叫樹
build/   results/        產出物，已在 .gitignore
```

## 比較的變體

| 變體 | 來源 | 分派方式 | 回應內容 | 用途 |
|---|---|---|---|---|
| v0-kthread | `origin/kthread_test` + patch | 每連線 `kthread_run()` | dummy "Hello World!" | E1 baseline |
| v1-cmwq | `origin/CMWQ_test` + patch | 每連線 `queue_work()` | dummy | E1 對照組 |
| v2-printk | `2bac8ea` | CMWQ | 真檔案服務 | E4（含 pr_info） |
| v2-current | 目前分支 | CMWQ | 真檔案服務 | E3、E4、E5 |

**為什麼 v0/v1 能做因果歸因** `[Empirical: git diff origin/kthread_test origin/CMWQ_test]`：兩個分支的差異只有 CMWQ 那一個 commit（`7332419`）與 mempool 銷毀。patch 把兩邊都去掉每請求一次的 `pr_info("requested_url")`，並把 CMWQ_test 修成正確（它原本每條連線的 `http_request` 直到 rmmod 才釋放，跑十萬個請求就漏十萬個物件，這本身會影響效能）。v1 多了一把 mutex 保護 `daemon_list`，這是對 CMWQ **不利**的偏差，所以若 v1 仍然勝出，結論是保守的。

**宣稱的正確措辭**：「在 dummy response、每請求一條新連線的負載下，把 per-connection kthread 換成 CMWQ work item，吞吐量變化 X%（95% CI [a, b]）」。這是「架構切換」的效果，不是「CMWQ 本身」的效果，因為中間沒有 thread-pool 變體（V1）。

**htstress 的特性要寫明** `[Spec/Doc: htstress.c:57]`：它送 `HTTP/1.0`、不帶 keep-alive，所以**每個請求都是一條新連線**。這讓 E1 剛好量到分派路徑（accept → dispatch → worker 起跑），但也代表數字不能外推到 keep-alive 負載。

## E0：環境與雜訊底線

目的：知道「多大的差異才算差異」。

1. `performance` governor、關 turbo/boost（`common.sh` 會警告並記錄在 `results/raw/*.env`）。
2. `CLIENT_CPUS` 把 htstress 綁在固定 CPU，例如 8 核機器用 `CLIENT_CPUS=4-7`。
3. `dmesg -n 1` 或確認 console loglevel，避免任何 log 打到 console。
4. A/A 測試：同一個 `.ko` 跑兩組各 10 次。
   ```
   scripts/bench/run_htstress.sh -k build/ko/v1-cmwq.ko -l aa-1 -r 10 -c 64 -o results/e0.csv
   scripts/bench/run_htstress.sh -k build/ko/v1-cmwq.ko -l aa-2 -r 10 -c 64 -o results/e0.csv
   python3 scripts/bench/summarize.py results/e0.csv --base aa-1
   ```
   **通過條件**：每組 CV < 3%，且 aa-2/aa-1 的 95% CI 包含 1.0。不通過就先處理環境，不要往下做。

## E1：架構切換的吞吐量（v0 vs v1）

```
scripts/bench/build_variants.sh
for c in 1 8 64 256; do
  scripts/bench/run_htstress.sh -k build/ko/v0-kthread.ko -r 10 -c $c -o results/e1.csv
  scripts/bench/run_htstress.sh -k build/ko/v1-cmwq.ko   -r 10 -c $c -o results/e1.csv
done
python3 scripts/bench/summarize.py results/e1.csv --by label,c --base v0-kthread
```

只有 CI 不含 1.0 的格子可以引用。

## E2：機制解釋（為什麼 E1 會有差）

`[Spec/Doc: kernel/kthread.c __kthread_create_on_node()]`：`kthread_create_on_node()` 不是自己 fork，而是把請求放進 `kthread_create_list`、`wake_up_process(kthreadd_task)`，然後 `wait_for_completion_killable()` 睡到 kthreadd 建好 task 為止。也就是說 **accept daemon 每條連線都要睡一次、等另一個 thread 做完 `copy_process()`**。

`[Spec/Doc: kernel/workqueue.c __queue_work()]`：`queue_work()` 只是把 work item 掛到 pool 的 worklist，必要時喚醒一個閒置 kworker，不睡眠。

`[Inference, 由 E2 驗證]`：v0 的 daemon 每連線服務時間 = 數十 µs 級、主要是 off-CPU；v1 是 µs 級、幾乎沒有 off-CPU。

trace 時要手動載入模組（`run_htstress.sh` 每次都會重新載入，daemon 的 tid 會變）：

```
sudo insmod build/ko/v0-kthread.ko                                   # 之後換 v1-cmwq.ko 再做一次
sudo bpftrace scripts/trace/dispatch_cost.bt $(pgrep -o -x khttpd)   # 終端 1
./htstress -n 100000 -c 64 -t 4 http://127.0.0.1:8081/               # 終端 2，跑完回終端 1 按 Ctrl-C
sudo bpftrace scripts/trace/queue_latency.bt $(pgrep -o -x khttpd)   # 同上再做一次
sudo rmmod khttpd
```

Trace 本身有 overhead（每個 probe 約 µs 級），所以 E2/E3 只用來看**分佈與相對比例**，吞吐量數字一律以 E1 不開 trace 的結果為準。

看 `@service_ns`、`@service_offcpu_ns`、`@kthread_create_ns` vs `@queue_work_ns`、`@accept_to_first_recv_us`。

## E3：worker 時間花在哪（決定要不要換 picohttpparser）

在 v2-current 上，請求一個真實檔案：

```
sudo insmod build/ko/v2-current.ko doc_root=$PWD/
sudo bpftrace scripts/trace/worker_phases.bt $(pgrep -o -x khttpd)   # 終端 1
./htstress -n 100000 -c 64 -t 4 http://127.0.0.1:8081/README.md      # 終端 2
sudo scripts/trace/ftrace_worker.sh /README.md results/ftrace-file.txt
sudo rmmod khttpd
```

`run_htstress.sh` 對有 `doc_root` 參數的模組會自動帶 `doc_root=<repo>/`（可用 `DOC_ROOT=` 覆寫）；預設值 `/home/jordan/linux2025/khttpd/` 在別台機器上不存在。

**決策規則** `[Engineering Principle: Amdahl]`：若 `parse` 佔 worker on-CPU 時間 < 10%，換 parser 的上限收益 < 10%，不值得引入新的 parser 與它的 buffer 模型；把力氣放在佔比最大的那一段。picohttpparser 在 kernel 只能用 scalar 路徑（SSE4.2 需要 `kernel_fpu_begin/end`），所以它官方的 userspace 數字不能引用，必須在 E0 規程下重新量。

注意 `recv` 包含睡著等資料的時間，不是 CPU 時間；比較 CPU 佔比時要排除它。

## E4：pr_info 在檔案服務路徑上的成本

```
URL_PATH=/README.md scripts/bench/run_htstress.sh -k build/ko/v2-printk.ko  -r 10 -c 64 -o results/e4.csv
URL_PATH=/README.md scripts/bench/run_htstress.sh -k build/ko/v2-current.ko -r 10 -c 64 -o results/e4.csv
python3 scripts/bench/summarize.py results/e4.csv --base v2-printk
```

這個數字本身就是很好的面試素材：「我發現檔案路徑每請求打 4 行 printk，量出它吃掉 X% 吞吐量」。

關於舊的 +64.3%（b7f8d22，2025-06）：當時還沒有 `mime_type.c`，兩個 arm 裡都有的是 `pr_info("requested_url")`。它不能引用的原因是：兩邊都含 printk、只跑一次、只有 HTTP/1.0 負載、沒有 thread-pool 對照組。E1 修的就是前三點；第四點用「架構切換」措辭 + E2 機制量測補足。

## E5：bound vs unbound workqueue（roadmap phase 3）

需要模組支援 `wq_unbound=0|1`（正確性修正合併後加入，見 ROADMAP.md）。

`[Spec/Doc: kernel/workqueue.c __queue_work()]`：`queue_work()` 傳的是 `WORK_CPU_UNBOUND`；對 per-cpu workqueue，`cpu = raw_smp_processor_id()`，也就是**排入工作的那顆 CPU**。khttpd 只有一個 accept daemon 在排工作，所以：

`[Inference, 由 E5 驗證]`：per-cpu 模式下，所有連線的 work 都會落在 daemon 當下所在的 CPU（daemon 遷移時才換），多核擴展性差；unbound 模式由 `wq_select_unbound_cpu()` 與 affinity scope（6.6–6.18 預設 `cache`，主線已改為 `cache_shard`，見 `/sys/module/workqueue/parameters/default_affinity_scope`）分散到多顆 CPU，但失去 cache locality。哪個好取決於 concurrency 與每請求 CPU 成本，**必須量**。

```
scripts/bench/matrix_wq.sh -C "1 8 64 256 1024"
python3 scripts/bench/summarize.py results/e5-wq-matrix.csv --by label,c --base percpu
sudo bpftrace scripts/trace/queue_latency.bt $(pgrep -o -x khttpd)   # 看 @ran_on_queuing_cpu
sudo python3 <linux>/tools/workqueue/wq_monitor.py khttpd            # 需要 drgn
```

佐證資料：`results/raw/*.mpstat`（per-CPU 使用率是否集中在一顆）、`*.perfstat`（context-switches、cpu-migrations）。

## 腳本的驗證狀態

在 Ubuntu 24.04 + linux-headers-6.8 上 `build_variants.sh` 能建出四個 `.ko`；`summarize.py` 用合成資料測過；`.bt` 腳本通過 bpftrace 0.20 的語法/型別檢查。**尚未在載入 khttpd 的真機上跑過**（建置環境不能 insmod），第一次跑請先用 `curl` 單發確認每個 map 都有資料。

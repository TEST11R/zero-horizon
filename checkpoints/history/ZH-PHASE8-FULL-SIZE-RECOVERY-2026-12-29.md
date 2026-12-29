# Phase 8 actual full-size segmented recovery — 2026-12-29

AI work, NOT RELEASE, not independently reviewed by a human specialist.

The ERA ARM64 isolated native recovery test completed at 16:23:45 UTC. The real synthetic payload was exactly 20,635,145 bytes in five canonical native Racks. All 429 closed operation steps and 11 independently witnessed authority migrations completed with the unchanged 100-wake maximum, four steps per 61-second window, and bounded audit limit. The actual operator CLI independently verified the final manifest and exact original source backup hashes. Test elapsed 7,279.09 seconds; one passed, zero failed. The controller recorded `TEST_EXIT=0 DISK_GUARD=0 CLOSED=1` and verified the disposable fixture was closed and removed. The root/data guard thresholds remained 82% and 84%; after fixture removal actual usage was root 79%, data 82%.

## Exact inputs and evidence

| Item | SHA-256 |
|---|---|
| Prior canonical engine (source feb8a6a4d1d66f9e7a914f0d2aee5bcb59f51335) | `1af1713da044ccef498f5c75e125e372b074da7ec03528920ac5574a72f743c5` |
| Independent synthetic recorder | `c0304f0544b57e35282da540c715f4911994666ba5321bd3b5a32f721f0902c3` |
| Operator CLI | `f8c90b8688896a682a2fb11fe128ce62e98e6edb005cb8b700ff147ea411b796` |
| Test executable | `937a0fa89b2af9a5228a4634afcad130f8fe86a92d5c4f3853dae413a3f95f9f` |
| Input custody record | `8527581c2624449182379c467b18ded3be89a84fd60ae7827d30ab486433e2f2` |
| Test log | `8d24066597ea654d7a6be7933a6c6ce153b4b49a3f05699d3c4ae7bb6db00d26` |
| Controller status | `e487678c2da3cc57dc37cb21418d8357a569443a8c65974784200fd66b1d05c3` |
| Guard monitor log | `acac726455b155c11c4728edc553cb584ead1a57bd957bc9b950e789a5bb9c79` |
| Exact driver | `a826fac2e5988d91f3e6a90834a8c43b08bcbb6e68fe9704205c02d9d6594a2b` |

Evidence retained under `/var/tmp/zh-segmented-audit-budget.F89rpix7/` as `scale-full-v2.log`, `scale-full-v2.status`, `scale-full-v2-monitor.log` and inputs. Scope is synthetic; this is not a backup or proof of restored live ERA data, critical Vault release, or authorization of activation. The new startup-fixed canonical engine ab1925a (SHA bcd44602...) separately passed a real 65,555-byte migration and exact CLI verification, but this full-scale test used the previous exact engine, not those new bytes. The full-size result must not be relabeled as a new-engine proof. Native live deployment remains unchanged.

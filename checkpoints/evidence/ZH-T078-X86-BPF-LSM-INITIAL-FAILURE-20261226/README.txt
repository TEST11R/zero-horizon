ZH-T078 initial x86 BPF-LSM/BTF CP167 qualification — diagnostic failure evidence
Date: 2026-12-26 IST
Scope: disposable QEMU TCG boot only. No original 21C image or production service was changed.

Kernel candidate had CONFIG_BPF_LSM=y, CONFIG_DEBUG_INFO_BTF=y, CONFIG_BPF_JIT=y and network options enabled. It did have CONFIG_FTRACE=y, but CONFIG_FUNCTION_TRACER was unset. The test used the existing x86 Zero Core runtime qualification harness and the static x86_64 arcum-bpf-command-policy-guest binary.

Result: full-seal-init failed at creation of the CP167 task_free completion BPF LSM link with errno EBUSY. BTF lookup and the production seal selfcheck succeeded first. Temporary diagnostic instrumentation around bpf_trampoline_link_prog recorded:
ZH078_TRAMP_LINK_EBUSY ext=NULL, progs_cnt=0, kind=1, prog=arcum_tfree
This excludes an already attached extension program or existing trampoline program list. With function tracing disabled, the likely failure is the trampoline's ftrace registration/update path. This is a diagnosis to be tested, not a release conclusion.

The kernel source diagnostic patch is retained as trampoline-diagnostic.patch.gz for audit. It is not a production change and must be removed before any candidate is treated as final. The follow-up candidate enables CONFIG_FUNCTION_TRACER, CONFIG_DYNAMIC_FTRACE and CONFIG_DYNAMIC_FTRACE_WITH_REGS.

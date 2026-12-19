# Seal recovery journal

The journal records PREPARING, ARMING, ARMED and RECOVERY_REQUIRED transitions
as fixed-size, checksummed, append-only records. A missing journal reports
IDLE. Symlinks, hardlinks, unsafe ownership or permissions, partial records,
checksum failures, sequence gaps, generation rollback and invalid transitions
fail closed. Writes are serialized with flock and fsynced; creation also fsyncs
the containing directory.

The journal is local host storage, not a trusted anti-rollback root. Host root
or a provider hypervisor may roll it back. It does not recover secrets, restore
a sealed kernel state, or automatically restart a workload. A caller must
validate the owner proof before passing the explicit owner-proof gate to
RECOVERY_REQUIRED.

Production broker startup and key-release gating are not yet wired to this
module. Until that integration is reviewed and tested, the module is a
persistent recovery-state primitive only, not a complete reboot recovery path.

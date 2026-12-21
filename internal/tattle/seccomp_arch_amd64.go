//go:build linux && amd64

package tattle

const (
	AuditArch          = 0xC000003E // AUDIT_ARCH_X86_64
	SysConnect         = 42
	SysSendto          = 44
	SysSendmsg         = 46
	sysSendmmsg        = 307
	sysSeccomp         = 317
	sysProcessVMReadv  = 310
	prSetNoNewPrivs    = 38
	seccompSetModeFilt = 1
)

//go:build linux && arm64

package tattle

const (
	AuditArch          = 0xC00000B7 // AUDIT_ARCH_AARCH64
	SysConnect         = 203
	SysSendto          = 206
	SysSendmsg         = 211
	sysSendmmsg        = 269
	sysSeccomp         = 277
	sysProcessVMReadv  = 270
	prSetNoNewPrivs    = 38
	seccompSetModeFilt = 1
)

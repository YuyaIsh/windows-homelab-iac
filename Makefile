CONFIG_PATH := config/firewall.desired.json
WIN_CONFIG_PATH := $(shell wslpath -w "$(PWD)/$(CONFIG_PATH)")
WIN_PLAN_SCRIPT := $(shell wslpath -w "$(PWD)/scripts/plan-firewall.ps1")
WIN_APPLY_SCRIPT := $(shell wslpath -w "$(PWD)/scripts/apply-firewall.ps1")
WIN_DESTROY_SCRIPT := $(shell wslpath -w "$(PWD)/scripts/destroy-firewall.ps1")

.PHONY: plan apply destroy

# UNC (\\wsl.localhost\...) は bash の二重引用符内で \ が食われるため、パスは単引用符で渡す。
plan:
	powershell.exe -ExecutionPolicy Bypass -File '$(WIN_PLAN_SCRIPT)' -ConfigPath '$(WIN_CONFIG_PATH)'

apply:
	powershell.exe -ExecutionPolicy Bypass -File '$(WIN_APPLY_SCRIPT)' -ConfigPath '$(WIN_CONFIG_PATH)'

destroy:
	powershell.exe -ExecutionPolicy Bypass -File '$(WIN_DESTROY_SCRIPT)'

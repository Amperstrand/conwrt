include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-deviceschedule
PKG_VERSION:=0.0.1
PKG_RELEASE:=1
PKG_LICENSE:=Apache-2.0
PKG_MAINTAINER:=Amperstrand

LUCI_TITLE:=Per-device internet pause/resume (device-schedule runtime overrides)
LUCI_DEPENDS:=+rpcd +ucode +rpcd-mod-ucode +firewall4
# The scheduled windows themselves are rendered by conwrt's
# scripts/erx_device_schedule.py over SSH; this package only ships the
# on-router override surface (ubus object + LuCI view + ACL + menu).

LUCI_MINIFY_LUA:=1

include ../../luci.mk

# call BuildPackage - OpenWrt buildroot signature

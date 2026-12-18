"""antigravity-unlock-region 跨平台核心包。

对外只暴露版本号与少量共享常量,三个核心模块(patcher / platform_adapter / proxy)
各自内聚,互不依赖平台专属特性。
"""

TOOL_VERSION = "2.0.0"

# 地区解锁相关的 Go 符号名(新旧两代并存)
REGION_FUNCS = (
    "authclient.checkFreeTierEligibility",
    "authclient.ValidateAndOnboardAccount",
)

__all__ = ["TOOL_VERSION", "REGION_FUNCS"]

"""Unified entrypoint wiring L1 Proxy (:3001), L2 Detection, L3 Deception, and L4 SOC (:3002)."""

from __future__ import annotations

import argparse
import asyncio
import logging
import signal
from dataclasses import dataclass

from miguan.config import load_config
from miguan.deception import DeceptionEngine
from miguan.detection import DetectionEngine
from miguan.models import MiguanConfig
from miguan.proxy import BypassController, Gatekeeper, MiguanProxyServer
from miguan.soc import SOCDashboardServer, SOCReporter

logger = logging.getLogger("miguan")


@dataclass
class MiguanRuntime:
    """Assembled MIGUAN runtime hosting both attack-surface proxy and isolated SOC dashboard."""

    config: MiguanConfig
    bypass: BypassController
    gatekeeper: Gatekeeper
    detector: DetectionEngine
    deception: DeceptionEngine
    soc: SOCReporter
    proxy: MiguanProxyServer
    dashboard: SOCDashboardServer

    @classmethod
    def build(cls, config: MiguanConfig) -> "MiguanRuntime":
        bypass = BypassController(config)
        gatekeeper = Gatekeeper(config)
        detector = DetectionEngine(config)
        deception = DeceptionEngine(config)
        soc = SOCReporter(config)
        proxy = MiguanProxyServer(
            config=config,
            bypass=bypass,
            detector=detector,
            deception=deception,
            soc=soc,
            gatekeeper=gatekeeper,
        )
        dashboard = SOCDashboardServer(
            config=config,
            bypass=bypass,
            detector=detector,
            deception=deception,
            soc=soc,
            proxy_stats_fn=proxy.get_stats,
        )
        return cls(
            config=config,
            bypass=bypass,
            gatekeeper=gatekeeper,
            detector=detector,
            deception=deception,
            soc=soc,
            proxy=proxy,
            dashboard=dashboard,
        )

    async def start(self) -> None:
        try:
            await self.soc.start()
            await self.proxy.start()
            await self.dashboard.start()
        except BaseException:
            await self.stop()
            raise
        logger.info(
            "MIGUAN started | proxy=http://%s:%s | soc=http://%s:%s | mode=%s | bypass=%s",
            self.config.listen_host,
            self.proxy.bound_port,
            self.config.admin_host,
            self.dashboard.bound_port,
            self.config.mode.value,
            self.bypass.is_bypassed(),
        )

    async def stop(self) -> None:
        for name, comp in (
            ("dashboard", self.dashboard),
            ("proxy", self.proxy),
            ("soc", self.soc),
        ):
            try:
                await comp.stop()
            except Exception:  # noqa: BLE001
                logger.exception("Error stopping %s", name)
        logger.info("MIGUAN stopped cleanly")


async def run_forever(config: MiguanConfig) -> None:
    runtime = MiguanRuntime.build(config)
    stop_event = asyncio.Event()

    loop = asyncio.get_running_loop()
    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                loop.add_signal_handler(sig, stop_event.set)
            except (NotImplementedError, RuntimeError):
                pass

    await runtime.start()
    try:
        await stop_event.wait()
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        await runtime.stop()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="MIGUAN Anti-AI Agent Honeypot Proxy")
    parser.add_argument("--config", default=None, help="Path to JSON config file")
    parser.add_argument("--dotenv", default=None, help="Path to .env file")
    parser.add_argument("--log-level", default="INFO", help="Logging level")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    cfg = load_config(config_path=args.config, dotenv_path=args.dotenv)
    try:
        asyncio.run(run_forever(cfg))
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

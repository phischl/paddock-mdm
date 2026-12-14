"""The restart banner and its Later button against the fake agent (plan M20 decision 17)."""

from __future__ import annotations

import os
import shutil
import tempfile
import unittest
from datetime import timezone

from paddock_self_service import i18n
from paddock_self_service.client import Client
from paddock_self_service.controller import Controller
from paddock_self_service.model import RebootView
from paddock_self_service.notice import NoticeState
from paddock_self_service.presenter import reboot_banner

from fakeagent import FakeAgent
from support import FakeView, SyncScheduler


def scheduled(**kw) -> dict:
    base = {
        "state": "scheduled",
        "pending_since": "2026-12-01T08:00:00Z",
        "due_at": "2026-12-08T22:30:00.123456789Z",
        "deferrals_used": 0,
        "max_deferrals": 2,
        "deferral_hours": 24,
        "can_defer": True,
    }
    base.update(kw)
    return base


class RebootBannerTest(unittest.TestCase):
    def setUp(self) -> None:
        i18n.setup(languages=["en"])
        self.agent = FakeAgent().start()
        self.addCleanup(self.agent.stop)
        self.addCleanup(shutil.rmtree, self.agent.dir, True)
        config = tempfile.mkdtemp(prefix="paddock-ss-config-")
        self.addCleanup(shutil.rmtree, config, True)
        self.view = FakeView()
        self.sched = SyncScheduler()
        client = Client(self.agent.path, timeout=5, clock=self.sched.clock)
        self.controller = Controller(client, self.view, self.sched, NoticeState(os.path.join(config, "ss")))

    def test_banner_only_for_a_scheduled_restart(self) -> None:
        for state in ("none", "pending", "notified", "blocked"):
            self.agent.reboot = {"state": state, "due_at": "2026-12-08T22:30:00Z"}
            self.controller.refresh_reboot()
            self.assertIsNone(self.view.reboot, state)
        self.agent.reboot = scheduled()
        self.controller.refresh_reboot()
        self.assertIsNotNone(self.view.reboot)

    def test_inhibited_restart_keeps_the_banner(self) -> None:
        self.agent.reboot = scheduled(state="inhibited")
        self.controller.refresh_reboot()
        banner = self.view.reboot
        self.assertTrue(banner.can_defer)
        self.assertIn("waiting to restart", banner.text)
        self.assertNotIn("2026-12", banner.text)
        self.agent.reboot = scheduled(state="inhibited", deferrals_used=2, can_defer=False)
        self.controller.refresh_reboot()
        self.assertFalse(self.view.reboot.can_defer)
        self.assertNotIn("postpone", self.view.reboot.text)

    def test_banner_shows_the_time_and_the_button(self) -> None:
        self.agent.reboot = scheduled()
        self.controller.refresh_reboot()
        banner = self.view.reboot
        self.assertTrue(banner.can_defer)
        self.assertEqual(banner.button, "Later")
        self.assertIn("22:30", reboot_banner(RebootView.parse(self.agent.reboot), timezone.utc).text)
        self.assertIn("You can postpone it 2 more time(s).", banner.text)

    def test_button_is_off_without_a_deferral_left(self) -> None:
        self.agent.reboot = scheduled(deferrals_used=2, can_defer=False)
        self.controller.refresh_reboot()
        self.assertFalse(self.view.reboot.can_defer)
        self.assertNotIn("You can postpone", self.view.reboot.text)

    def test_later_moves_the_time(self) -> None:
        self.agent.reboot = scheduled(due_at="2026-12-08T22:30:00Z")
        self.controller.refresh_reboot()
        before = self.view.reboot.text
        self.controller.defer_reboot()
        self.assertEqual(self.agent.deferrals, 1)
        self.assertNotEqual(self.view.reboot.text, before)
        self.assertIn("2026-12-09", reboot_banner(RebootView.parse(self.agent.reboot), timezone.utc).text)
        self.assertEqual(self.view.messages, ["The restart was postponed"])

    def test_the_last_deferral_turns_the_button_off(self) -> None:
        self.agent.reboot = scheduled(deferrals_used=1)
        self.controller.refresh_reboot()
        self.controller.defer_reboot()
        self.assertFalse(self.view.reboot.can_defer)

    def test_refused_deferral_shows_the_reason(self) -> None:
        self.agent.reboot = scheduled(deferrals_used=2, can_defer=False)
        self.controller.defer_reboot()
        self.assertEqual(self.agent.deferrals, 0)
        self.assertEqual(self.view.messages, ["The restart cannot be postponed any more"])
        self.agent.reboot = {"state": "none"}
        self.controller.defer_reboot()
        self.assertEqual(self.view.messages[-1], "No restart is scheduled")

    def test_unreachable_agent_hides_the_banner(self) -> None:
        self.agent.reboot = scheduled()
        self.controller.refresh_reboot()
        self.agent.stop()
        self.controller.refresh_reboot()
        self.assertIsNone(self.view.reboot)

    def test_garbage_is_no_banner(self) -> None:
        self.agent.reboot = {"state": "scheduled", "due_at": "tomorrow"}
        self.controller.refresh_reboot()
        self.assertIsNone(self.view.reboot)

    def test_german_text(self) -> None:
        localedir = tempfile.mkdtemp(prefix="paddock-ss-locale-")
        self.addCleanup(shutil.rmtree, localedir, True)
        self.addCleanup(i18n.setup, None, ["en"])
        import msgfmt_helper

        msgfmt_helper.compile_de(localedir)
        i18n.setup(localedir, ["de"])
        banner = reboot_banner(RebootView.parse(scheduled()), timezone.utc)
        self.assertEqual(banner.button, "Später")
        self.assertTrue(banner.text.startswith("Dieses Gerät startet am 2026-12-08 22:30 neu"))


if __name__ == "__main__":
    unittest.main()

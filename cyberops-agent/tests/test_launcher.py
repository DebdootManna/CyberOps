"""Offline launcher and service ownership tests."""

import json
import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cyberops.launcher import cli
from cyberops.launcher.config import LauncherConfig
from cyberops.launcher.lifecycle import LifecycleController, LifecycleError
from cyberops.launcher.supervisor import SupervisorController


class LauncherConfigTests(unittest.TestCase):
    def test_defaults_are_loopback_and_omniroute_is_optional(self):
        config = LauncherConfig.load()
        self.assertEqual(config.dashboard_host, "127.0.0.1")
        self.assertFalse(config.auto_start_omniroute)
        self.assertFalse(config.auto_start_docker)
        self.assertEqual(config.provider, "mock")

    def test_non_loopback_dashboard_and_provider_urls_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "cyberops.json").write_text(json.dumps({"dashboard_host": "0.0.0.0"}))
            with self.assertRaisesRegex(ValueError, "dashboard_host"):
                LauncherConfig.load(root)
            (root / "cyberops.json").write_text(json.dumps({"omniroute_base_url": "http://localhost.evil.test/v1"}))
            with self.assertRaisesRegex(ValueError, "exact loopback"):
                LauncherConfig.load(root)
            (root / "cyberops.json").write_text(json.dumps({"omniroute_base_url": "http://localhost:99999/v1"}))
            with self.assertRaisesRegex(ValueError, "invalid port"):
                LauncherConfig.load(root)

    def test_secrets_and_unknown_settings_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "cyberops.json").write_text('{"api_key":"should-not-be-here"}')
            with self.assertRaisesRegex(ValueError, "environment-only"):
                LauncherConfig.load(root)
            (root / "cyberops.json").write_text('{"unexpected":true}')
            with self.assertRaisesRegex(ValueError, "unknown launcher setting"):
                LauncherConfig.load(root)

    def test_compose_path_cannot_be_redirected_to_another_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "cyberops.json").write_text(json.dumps({"omniroute_compose_file": "/tmp/other.yml"}))
            with self.assertRaisesRegex(ValueError, "restricted to the repository"):
                LauncherConfig.load(root)

    def test_internal_api_port_is_valid_and_distinct(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "cyberops.json").write_text(json.dumps({"api_port": 8765}))
            with self.assertRaisesRegex(ValueError, "distinct"):
                LauncherConfig.load(root)
            (root / "cyberops.json").write_text(json.dumps({"api_port": True}))
            with self.assertRaisesRegex(ValueError, "integer"):
                LauncherConfig.load(root)

    def test_public_settings_never_include_secret_values(self):
        config = LauncherConfig.load()
        self.assertFalse({"api_key", "token", "secret"} & set(config.public_dict()))


class LifecycleOwnershipTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.config = LauncherConfig(root=root, omniroute_compose_file=str(root / "compose.yml"))
        self.manager = LifecycleController(self.config, "instance", "private-token")

    def tearDown(self):
        self.temp.cleanup()

    def test_existing_healthy_omniroute_is_not_claimed_or_restarted(self):
        with mock.patch.object(self.manager, "compose_status", return_value={
                "healthy": True, "started_by_launcher": False, "containers_present": True}), \
             mock.patch.object(self.manager, "_compose") as compose:
            result = self.manager.start_omniroute()
        self.assertFalse(result["changed"])
        compose.assert_not_called()
        self.assertFalse(self.manager._state.get("omni_started_by_launcher", False))

    def test_unhealthy_preexisting_containers_are_left_untouched(self):
        with mock.patch.object(self.manager, "compose_status", return_value={
                "healthy": False, "started_by_launcher": False, "containers_present": True}), \
             mock.patch.object(self.manager, "_compose") as compose:
            with self.assertRaisesRegex(LifecycleError, "already exist but are unhealthy"):
                self.manager.start_omniroute()
        compose.assert_not_called()

    def test_stop_only_controls_compose_when_owned(self):
        with mock.patch.object(self.manager, "_compose") as compose:
            result = self.manager.stop_omniroute()
        self.assertFalse(result["changed"])
        compose.assert_not_called()
        self.manager._state["omni_started_by_launcher"] = True
        compose.return_value.returncode = 0
        with mock.patch.object(self.manager, "_compose", return_value=mock.Mock(returncode=0)) as compose:
            result = self.manager.stop_omniroute()
        self.assertTrue(result["changed"])
        compose.assert_called_once_with("down", timeout=60)

    def test_launcher_token_is_compared_without_disclosing_it(self):
        self.assertTrue(self.manager.owns_token("private-token"))
        self.assertFalse(self.manager.owns_token("wrong"))

    def test_compose_requires_loopback_ports_and_private_redis(self):
        safe = json.dumps({"services": {"omniroute": {"ports": [
            {"host_ip": "127.0.0.1", "published": "20128"}]}, "redis": {"ports": []}}})
        with mock.patch.object(self.manager, "_compose", return_value=mock.Mock(returncode=0, stdout=safe)):
            self.manager._validate_compose()
        exposed = json.dumps({"services": {"omniroute": {"ports": [
            {"host_ip": "0.0.0.0", "published": "20128"}]}, "redis": {"ports": []}}})
        with mock.patch.object(self.manager, "_compose", return_value=mock.Mock(returncode=0, stdout=exposed)):
            with self.assertRaisesRegex(LifecycleError, "non-loopback"):
                self.manager._validate_compose()
        redis_published = json.dumps({"services": {"omniroute": {"ports": []},
                                                       "redis": {"ports": [{"published": "6379"}]}}})
        with mock.patch.object(self.manager, "_compose", return_value=mock.Mock(returncode=0, stdout=redis_published)):
            with self.assertRaisesRegex(LifecycleError, "publish Redis"):
                self.manager._validate_compose()


class SupervisorOwnershipTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.config = LauncherConfig(root=root, omniroute_compose_file=str(root / "compose.yml"),
                                     startup_timeout_seconds=5)
        self.manager = SupervisorController(self.config, "instance", "private-token", python="python3")

    def tearDown(self):
        if self.manager.process and self.manager.process.poll() is None:
            self.manager.stop_app()
        self.temp.cleanup()

    def test_unmanaged_internal_api_port_is_never_claimed(self):
        with mock.patch.object(self.manager, "_health", return_value=True), \
             mock.patch("cyberops.launcher.supervisor.subprocess.Popen") as popen:
            with self.assertRaisesRegex(LifecycleError, "unmanaged process"):
                self.manager.start_app()
        popen.assert_not_called()

    def test_start_and_stop_only_control_the_owned_child(self):
        child = mock.Mock()
        child.pid = 4321
        child.poll.return_value = None
        child.wait.return_value = 0
        with mock.patch.object(self.manager, "_health", side_effect=[False, True, True]), \
             mock.patch("cyberops.launcher.supervisor.subprocess.Popen", return_value=child) as popen:
            started = self.manager.start_app()
        self.assertTrue(started["running"])
        command = popen.call_args.args[0]
        self.assertEqual(command[-1], "_serve")
        self.assertEqual(popen.call_args.kwargs["env"]["CYBEROPS_INTERNAL_API_HOST"], "127.0.0.1")
        self.assertNotIn("CYBEROPS_LAUNCH_TOKEN", popen.call_args.kwargs["env"])
        stopped = self.manager.stop_app()
        self.assertTrue(stopped["changed"])
        child.terminate.assert_called_once()

    def test_repeated_start_does_not_spawn_a_second_child(self):
        child = mock.Mock()
        child.pid = 5678
        child.poll.return_value = None
        self.manager.process = child
        with mock.patch.object(self.manager, "_health", return_value=True), \
             mock.patch("cyberops.launcher.supervisor.subprocess.Popen") as popen:
            result = self.manager.start_app()
        self.assertFalse(result["changed"])
        popen.assert_not_called()

    def test_api_proxy_uses_fixed_loopback_upstream_and_filters_headers(self):
        response = mock.MagicMock()
        response.status = 200
        response.headers.get.return_value = "application/json"
        response.read.return_value = b"{}"
        opener = mock.Mock()
        context = mock.MagicMock()
        context.__enter__.return_value = response
        opener.open.return_value = context
        self.manager.process = mock.Mock()
        self.manager.process.pid = 9876
        self.manager.process.poll.return_value = None
        with mock.patch.object(self.manager, "_health", return_value=True), \
             mock.patch("cyberops.launcher.supervisor.urllib.request.build_opener", return_value=opener):
            status, body, content_type = self.manager._proxy(
                "api/dashboard/report", "view=overview", "POST",
                {"Accept": "application/json", "Content-Type": "application/json",
                 "Origin": "http://127.0.0.1:8765", "X-CyberOps-CSRF": self.manager.csrf_token,
                 "Authorization": "must-not-forward"}, b"{}")
        request = opener.open.call_args.args[0]
        self.assertEqual(status, 200)
        self.assertEqual(body, b"{}")
        self.assertEqual(content_type, "application/json")
        self.assertEqual(request.full_url, "http://127.0.0.1:8766/api/dashboard/report?view=overview")
        self.assertEqual(request.get_header("Origin"), "http://127.0.0.1:8766")
        self.assertEqual(request.get_header("X-cyberops-csrf"), self.manager.csrf_token)
        self.assertIsNone(request.get_header("Authorization"))


class SupervisorAsgiContractTests(unittest.TestCase):
    @unittest.skipUnless(importlib.util.find_spec("fastapi"),
                         "FastAPI optional extra is not installed")
    def test_proxy_request_is_injected_as_asgi_request_not_query(self):
        from fastapi.routing import APIRoute
        from types import SimpleNamespace
        from cyberops.launcher.supervisor import create_supervisor_app

        controller = SimpleNamespace(csrf_token="csrf", instance_id="instance", token="private")
        app = create_supervisor_app(controller)
        proxy = next(route for route in app.routes
                     if isinstance(route, APIRoute) and route.path == "/{path:path}")
        self.assertFalse(any(param.name == "request" for param in proxy.dependant.query_params))
        self.assertEqual(proxy.dependant.request_param_name, "request")


class LauncherCliTests(unittest.TestCase):
    def test_setup_decline_does_not_create_virtualenv(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with mock.patch.object(cli, "ROOT", root), mock.patch("builtins.input", return_value="n"):
                self.assertEqual(cli._setup(), 1)
                self.assertFalse((root / ".venv").exists())

    def test_help_and_stop_without_state_are_safe(self):
        with self.assertRaises(SystemExit) as help_exit:
            cli.main(["--help"])
        self.assertEqual(help_exit.exception.code, 0)
        with mock.patch.object(cli, "LauncherConfig") as factory:
            config = mock.Mock()
            config.state_path.read_text.side_effect = FileNotFoundError
            factory.load.return_value = config
            self.assertEqual(cli.main(["stop"]), 0)


if __name__ == "__main__":
    unittest.main()

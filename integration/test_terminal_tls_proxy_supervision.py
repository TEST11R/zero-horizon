import importlib.util
import threading
import time
import unittest
from importlib.machinery import SourceFileLoader
from pathlib import Path


PROXY_PATH = Path(__file__).resolve().parents[1] / "scripts" / "zero-horizon-tls-proxy"
LOADER = SourceFileLoader("zero_horizon_tls_proxy", str(PROXY_PATH))
SPEC = importlib.util.spec_from_loader(LOADER.name, LOADER)
PROXY = importlib.util.module_from_spec(SPEC)
LOADER.exec_module(PROXY)


class TerminalTlsProxySupervisionTests(unittest.TestCase):
    def test_user_listener_startup_failure_fails_the_whole_proxy(self):
        user_failed = threading.Event()

        def fake_serve(bind, port, cert, key, backend_host, backend_port, owner=None):
            if port == 39444:
                user_failed.set()
                raise OSError("simulated User listener bind failure")
            self.assertEqual(port, 39445)
            self.assertTrue(user_failed.wait(timeout=1))
            # Let the User failure reach the supervising thread first.
            time.sleep(0.05)
            raise RuntimeError("Admin peer stopped after User failure")

        with self.assertRaises(SystemExit) as raised:
            PROXY.supervise_listeners(
                [
                    ("user", ("127.0.0.1", 39444, "cert", "key", "127.0.0.1", 18792, None)),
                    ("admin", ("127.0.0.1", 39445, "cert", "key", "127.0.0.1", 18793, None)),
                ],
                serve_function=fake_serve,
            )

        self.assertIn("user listener failed", str(raised.exception))
        self.assertIn("simulated User listener bind failure", str(raised.exception))


if __name__ == "__main__":
    unittest.main()

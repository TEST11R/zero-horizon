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


    def test_tls_client_disconnects_do_not_kill_listener(self):
        class StopServing(Exception):
            pass

        class FakeClient:
            def __init__(self):
                self.closed = False

            def close(self):
                self.closed = True

        class FakeTls:
            def close(self):
                pass

        class FakeBackend:
            def close(self):
                pass

        class FakeContext:
            def __init__(self):
                self.minimum_version = None
                self.calls = 0

            def load_cert_chain(self, cert, key):
                pass

            def wrap_socket(self, client, server_side=False):
                self.calls += 1
                if self.calls == 1:
                    raise OSError(107, "Transport endpoint is not connected")
                if self.calls == 2:
                    raise ConnectionResetError(104, "Connection reset by peer")
                return FakeTls()

        class FakeServer:
            def __init__(self, clients):
                self.clients = list(clients)
                self.accept_count = 0

            def setsockopt(self, *args):
                pass

            def bind(self, *args):
                pass

            def listen(self, *args):
                pass

            def accept(self):
                self.accept_count += 1
                if not self.clients:
                    raise StopServing()
                return self.clients.pop(0), ("127.0.0.1", 12345)

        class FakeThread:
            def __init__(self, *args, **kwargs):
                self.started = False

            def start(self):
                self.started = True

        from unittest.mock import patch

        aborted = FakeClient()
        reset = FakeClient()
        healthy = FakeClient()
        server = FakeServer([aborted, reset, healthy])
        context = FakeContext()
        worker_threads = []

        def make_thread(*args, **kwargs):
            thread = FakeThread(*args, **kwargs)
            worker_threads.append(thread)
            return thread

        with (
            patch.object(PROXY.ssl, "SSLContext", return_value=context),
            patch.object(PROXY.socket, "socket", return_value=server),
            patch.object(PROXY.socket, "create_connection", return_value=FakeBackend()),
            patch.object(PROXY.threading, "Thread", side_effect=make_thread),
        ):
            with self.assertRaises(StopServing):
                PROXY.serve(
                    "127.0.0.1", 39444, "unused-cert", "unused-key",
                    "127.0.0.1", 18792,
                )

        self.assertTrue(aborted.closed)
        self.assertTrue(reset.closed)
        self.assertEqual(context.calls, 3)
        self.assertEqual(server.accept_count, 4)
        self.assertEqual(len(worker_threads), 1)
        self.assertTrue(worker_threads[0].started)


if __name__ == "__main__":
    unittest.main()

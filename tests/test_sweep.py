import contextlib
import csv
import io
import json
import subprocess
import tempfile
import unittest
import urllib.error
from decimal import Decimal
from pathlib import Path
from unittest.mock import Mock, patch

import shard_candidates
import sweep
from candidates import parse_candidate, read_candidates
from rank_data import HEADER


FIXTURE = "turn://user:sample,pass@relay.example:3478"
NEXT = "turn://other.example:3478"
PROXY = "socks5h://127.0.0.1:65432"


def read_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as handle:
        return list(csv.reader(handle))


def response(status=200, body=b"", redirect="", size=None, speed=None):
    return sweep.CurlResponse(status, body, Decimal("0.123"), redirect, size, speed)


class CandidateTests(unittest.TestCase):
    def test_supported_forms(self):
        for source in (FIXTURE, "relay.example:3478|user|sample,pass",
                       "relay.example:3478|user:sample,pass"):
            with self.subTest(source=source):
                value = parse_candidate(source + "  # fixture comment\r\n")
                self.assertEqual(value.uri, FIXTURE)
                self.assertEqual(value.address, "relay.example:3478")
                self.assertEqual(value.username, "user")
                self.assertEqual(value.password, "sample,pass")
        self.assertEqual(parse_candidate("relay.example:3478").uri, "turn://relay.example:3478")
        self.assertEqual(parse_candidate("turn://192.0.2.1:65535").host, "192.0.2.1")
        self.assertIsNone(parse_candidate("  # comment\n"))
        self.assertIsNone(parse_candidate("\r\n"))

    def test_invalid_and_line_number(self):
        for source in ("https://relay.example:3478", "relay example:3478", "relay.example",
                       "relay.example:0", "relay.example:65536", "192.0.2.999:3478",
                       "turn://user@relay.example:3478", "relay.example:3478|user",
                       "relay.example:3478|u|p|extra", "relay.example:3478\nother.example:3478",
                       "turn://user:bad%2@relay.example:3478"):
            with self.subTest(source=source), self.assertRaises(ValueError):
                parse_candidate(source)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "fixture.txt")
            path.write_bytes(b"# comment\nrelay.example:3478\nno-endpoint\n")
            with self.assertRaisesRegex(ValueError, r"fixture\.txt:3:"):
                read_candidates(path)
            path.write_bytes(b"# comment\n\xff\n")
            with self.assertRaisesRegex(ValueError, r"fixture\.txt:2:"):
                read_candidates(path)

    def test_stable_dedup_and_empty_shard(self):
        with tempfile.TemporaryDirectory() as directory:
            path, out = Path(directory, "fixture.txt"), Path(directory, "shard.txt")
            path.write_bytes(("\ufeff" + FIXTURE + "\r\nrelay.example:3478|user|sample,pass\r\n" + NEXT).encode())
            candidates = read_candidates(path)
            self.assertEqual([value.uri for value in candidates], [FIXTURE, NEXT])
            shards = shard_candidates.partition_candidates(candidates + candidates, 3)
            self.assertEqual([[value.uri for value in shard] for shard in shards], [[FIXTURE], [NEXT], []])
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(shard_candidates.main(["2", "3", str(path), str(out)]), 0)
            self.assertEqual(out.read_bytes(), b"")


class CurlTests(unittest.TestCase):
    @patch("sweep.subprocess.run")
    def test_parameters_and_actual_metadata(self, run):
        meta = {"http_code": 200, "time_total": 1.625, "redirect_url": "",
                "size_download": 500000, "speed_download": 1}
        run.return_value = subprocess.CompletedProcess([], 0, b"body\n" + json.dumps(meta).encode() + b"\n")
        observation = sweep.curl_probe(PROXY, sweep.SPEED_URL, 10)
        params = run.call_args.args[0]
        self.assertIsInstance(params, list)
        self.assertEqual(params[params.index("--proxy") + 1], PROXY)
        self.assertEqual(params[params.index("--noproxy") + 1], "")
        self.assertFalse(run.call_args.kwargs.get("shell", False))
        self.assertEqual(observation.size, Decimal(500000))
        self.assertEqual(observation.speed, Decimal(1))
        self.assertEqual(observation.latency, Decimal("1.625"))

    @patch("sweep.subprocess.run")
    def test_timeout_transport_and_local_curl_errors(self, run):
        run.side_effect = subprocess.TimeoutExpired(["curl"], 10)
        self.assertIsNone(sweep.curl_probe(PROXY, sweep.SPEED_URL, 10))
        run.side_effect = None
        run.return_value = subprocess.CompletedProcess([], 28, b"partial data")
        self.assertIsNone(sweep.curl_probe(PROXY, sweep.SPEED_URL, 10))
        run.return_value = subprocess.CompletedProcess([], 23, b"")
        with self.assertRaisesRegex(RuntimeError, "23"):
            sweep.curl_probe(PROXY, sweep.SPEED_URL, 10)
        run.return_value = subprocess.CompletedProcess([], 0, b"\nmalformed local report\n")
        with self.assertRaisesRegex(RuntimeError, "HTTP"):
            sweep.curl_probe(PROXY, sweep.SPEED_URL, 10)
        run.side_effect = FileNotFoundError("fixture")
        with self.assertRaises(FileNotFoundError):
            sweep.curl_probe(PROXY, sweep.SPEED_URL, 10)


class BridgeTests(unittest.TestCase):
    @patch("sweep.subprocess.Popen")
    def test_ready_log_port_final_auth_and_precise_cleanup(self, popen):
        process = popen.return_value
        process.poll.return_value = None
        process.stderr = io.StringIO(
            "2026/12/03 00:00:00 turnbridge listening on 127.0.0.1:65432 -> TURN relay.example:3478\n"
            "2026/12/03 00:00:00 [turn] alloc slot 0: allocate: relay returned 401\n"
        )
        with sweep.Bridge(parse_candidate(FIXTURE)) as bridge:
            self.assertEqual(bridge.proxy, PROXY)
        self.assertTrue(bridge.auth_failed)
        self.assertEqual(popen.call_args.args[0][1:5], ["-listen", "127.0.0.1:0", "-server", "relay.example:3478"])
        self.assertEqual(popen.call_args.args[0][-4:], ["-u", "user", "-p", "sample,pass"])
        process.terminate.assert_called_once_with()
        process.kill.assert_not_called()
        process.wait.assert_called_once_with(timeout=2)

    @patch("sweep.subprocess.Popen")
    def test_no_ready_log_is_local_error_and_process_is_reaped(self, popen):
        process = popen.return_value
        process.stderr = io.StringIO("2026/12/03 00:00:00 local bind error\n")
        process.poll.return_value = None
        process.wait.side_effect = [subprocess.TimeoutExpired(["turnbridge"], 2), 0]
        with self.assertRaisesRegex(RuntimeError, "本地桥接未报告"):
            with sweep.Bridge(parse_candidate(FIXTURE)):
                self.fail("invalid bridge readiness")
        process.terminate.assert_called_once_with()
        process.kill.assert_called_once_with()
        self.assertEqual(process.wait.call_count, 2)


class ObservationTests(unittest.TestCase):
    @patch("sweep.time.sleep")
    @patch("sweep.curl_probe")
    def test_exit_validation_and_fallback(self, curl, sleep):
        address = "192.0.2.10"
        curl.side_effect = [response(body=b"not json"), response(body=address.encode())]
        self.assertEqual(sweep._exit_ip(PROXY), (address, Decimal("0.123"), {}, True))
        self.assertEqual([call.args[1] for call in curl.call_args_list],
                         [sweep.IPPURE_URL, sweep.IP_FALLBACK_URL])
        sleep.assert_not_called()

        curl.reset_mock()
        attributes = {"ip": address, "fraudScore": 12}
        curl.side_effect = [response(status=503), response(status=403),
                             response(body=json.dumps(attributes).encode())]
        self.assertEqual(sweep._exit_ip(PROXY), (address, Decimal("0.123"), attributes, False))
        self.assertEqual([call.args[1] for call in curl.call_args_list],
                         [sweep.IPPURE_URL, sweep.IP_FALLBACK_URL, sweep.IPPURE_URL])
        sleep.assert_called_once_with(1)

        curl.side_effect = [response(body=b"[]"), None, response(body=b'{"ip": "invalid"}')]
        self.assertEqual(sweep._exit_ip(PROXY), ("", None, {}, False))

    @patch("sweep.Bridge")
    @patch("sweep._precheck", return_value="")
    @patch("sweep._exit_ip", return_value=("", None, {}, False))
    def test_missing_exit_is_not_an_auth_assumption(self, _, _precheck, bridge_type):
        bridge = bridge_type.return_value.__enter__.return_value
        bridge.proxy = PROXY
        bridge.auth_failed = False
        row = sweep.probe_candidate(parse_candidate(FIXTURE))
        self.assertEqual((row[1], row[-1]), ("缺测", "缺测"))
        bridge.auth_failed = True
        row = sweep.probe_candidate(parse_candidate(FIXTURE))
        self.assertEqual((row[1], row[-1]), ("需要账密", "需要账密"))
        self.assertEqual(len(row), 19)

    @patch("sweep.curl_probe")
    def test_bandwidth_requires_complete_successful_download(self, curl):
        for invalid in (None, response(status=503, size=500000, speed=10),
                        response(size=499999, speed=10), response(size=500001, speed=10),
                        response(size=500000, speed=None), response(size=500000, speed=0)):
            with self.subTest(invalid=invalid):
                curl.return_value = invalid
                self.assertEqual(sweep._bandwidth(PROXY), "")
        curl.return_value = response(size=500000, speed=1)
        self.assertGreater(Decimal(sweep._bandwidth(PROXY)), Decimal(0))

    @patch("sweep.curl_probe")
    @patch("sweep._exit_ip", return_value=("192.0.2.10", Decimal("0.123"), {}, True))
    def test_missing_speed_keeps_verified_exit_but_excludes_row(self, _exit_ip, curl):
        curl.side_effect = lambda _proxy, url, *_args: {
            sweep.GOOGLE_URL: response(), sweep.BURST_URL: response(status=204), sweep.SPEED_URL: None,
        }[url]
        row = [""] * len(HEADER)
        sweep._measure(PROXY, row)
        self.assertEqual((row[1], row[5], row[6], row[-1]), ("192.0.2.10", "2", "", "缺测"))

    @patch("sweep.curl_probe")
    def test_retry_missing_purity_after_speed_sample(self, curl):
        address = "192.0.2.10"
        initial = {"ip": address, "fraudScore": 0, "isResidential": False}
        cases = [
            (initial, {"ip": address, "fraudScore": 99, "isResidential": True,
                       "isBroadcast": False}, ("0", "纯净", "否", "是"), 2),
            (initial, {"ip": "192.0.2.11", "isBroadcast": False},
             ("0", "纯净", "否", "未取到"), 2),
            ({**initial, "isBroadcast": True}, None, ("0", "纯净", "否", "否"), 1),
        ]
        for first, second, expected, attempts in cases:
            with self.subTest(second=second):
                curl.reset_mock()
                ippure_responses = iter((first, second))

                def probe(_proxy, url, *_args, **_kwargs):
                    if url == sweep.IPPURE_URL:
                        return response(body=json.dumps(next(ippure_responses)).encode())
                    if url == sweep.BURST_URL:
                        return response(status=204)
                    if url == sweep.SPEED_URL:
                        return response(size=500000, speed=1)
                    return response()

                curl.side_effect = probe
                row = [""] * len(HEADER)
                sweep._measure(PROXY, row)
                self.assertEqual(tuple(row[7:11]), expected)
                self.assertEqual((row[1], row[-1]), (address, "正常"))
                urls = [call.args[1] for call in curl.call_args_list]
                self.assertEqual(urls.count(sweep.IPPURE_URL), attempts)
                if attempts == 2:
                    self.assertEqual(urls[-2:], [sweep.SPEED_URL, sweep.IPPURE_URL])

    def test_redirect_uses_the_actual_host(self):
        real = sweep._google_observation(response(status=302, redirect="https://www.google.com.hk/"))
        misleading = sweep._google_observation(response(status=302, redirect="https://fixture.example/google.com.hk"))
        self.assertEqual(real[2], "大陆判定")
        self.assertEqual(misleading[2], "跳转异常")
        for status in (429, 500, 503):
            self.assertEqual(sweep._google_observation(response(status=status)), (str(status), "", "缺测"))

    @patch("sweep.urllib.request.urlopen")
    def test_geo_api_accepts_matching_success_and_is_optional(self, urlopen):
        row = [""] * len(HEADER)
        row[1] = "192.0.2.1"
        row[-1] = "正常"
        fixture = [{"status": "success", "query": "192.0.2.2", "city": "wrong"},
                   {"status": "success", "query": "192.0.2.1", "city": "Example, City",
                    "countryCode": "ZZ", "proxy": False}]
        urlopen.return_value.__enter__.return_value.read.return_value = json.dumps(fixture).encode()
        sweep.enrich_geo([row])
        self.assertEqual((row[11], row[12], row[16]), ("ZZ", "Example, City", "否"))
        with contextlib.redirect_stderr(io.StringIO()) as diagnostics:
            urlopen.return_value.__enter__.return_value.read.return_value = b"{}"
            sweep.enrich_geo([row])
            urlopen.side_effect = urllib.error.URLError("fixture")
            sweep.enrich_geo([row])
        self.assertEqual(len(diagnostics.getvalue().splitlines()), 2)
        self.assertEqual(row[-1], "正常")


class SweepOutputTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.source = Path(folder.name, "candidates.fixture")
        self.rank = Path(folder.name, "rank.csv")
        self.clean = Path(folder.name, "rank", "latest.csv")
        self.args = [str(self.source), str(self.rank), "2", str(self.clean)]
        sysout = contextlib.ExitStack()
        sysout.enter_context(contextlib.redirect_stdout(io.StringIO()))
        sysout.enter_context(contextlib.redirect_stderr(io.StringIO()))
        self.addCleanup(sysout.close)

    @patch("sweep.probe_candidate")
    def test_empty_input_writes_both_headers_and_does_not_probe(self, probe):
        self.source.write_text("# blank\n", encoding="utf-8")
        self.assertEqual(sweep.main(self.args), 0)
        self.assertEqual(read_csv(self.rank), [list(HEADER)])
        self.assertEqual(read_csv(self.clean), [list(HEADER)])
        probe.assert_not_called()

    @patch("sweep.enrich_geo")
    @patch("sweep.probe_candidate")
    def test_csv_preserves_one_full_row_per_uri_and_numeric_bandwidth(self, probe, _enrich):
        self.source.write_text(FIXTURE + "\nrelay.example:3478|user|sample,pass\n" + NEXT,
                               encoding="utf-8")

        def fake_probe(candidate):
            row = [""] * len(HEADER)
            row[0] = candidate.uri
            row[1] = "192.0.2.1" if candidate.uri == FIXTURE else "缺测"
            row[6] = "0.000001" if candidate.uri == FIXTURE else ""
            row[14] = "Fixture, ISP"
            row[-1] = "正常" if candidate.uri == FIXTURE else "缺测"
            return row

        probe.side_effect = fake_probe
        self.assertEqual(sweep.main(self.args), 0)
        full, clean = read_csv(self.rank), read_csv(self.clean)
        self.assertEqual([row[0] for row in full[1:]], [FIXTURE, NEXT])
        self.assertEqual([len(row) for row in full], [19, 19, 19])
        self.assertEqual(clean, full[:2])
        self.assertEqual(clean[1][14], "Fixture, ISP")

    @patch("sweep.probe_candidate", side_effect=RuntimeError("fixture worker failure"))
    def test_worker_exit_is_nonzero(self, _probe):
        self.source.write_text(FIXTURE, encoding="utf-8")
        self.assertNotEqual(sweep.main(self.args), 0)
        self.assertFalse(self.rank.exists())

    def test_output_failure_is_nonzero(self):
        self.source.write_text("# blank\n", encoding="utf-8")
        self.rank.mkdir()
        self.assertNotEqual(sweep.main(self.args), 0)


if __name__ == "__main__":
    unittest.main()

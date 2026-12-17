"""The outside scanner: its safety limits and its detectors. Only scans this machine's own loopback."""
import socket
import threading

import pytest

import outside


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.5", "192.168.1.1", "172.16.0.9", "169.254.169.254",
                                "100.64.1.1", "::1", "fd00::1", "not-an-ip", "0.0.0.0"])
def test_private_and_internal_addresses_are_refused(ip):
    with pytest.raises(outside.ScanRefused):
        outside.check_target(ip)


def test_public_addresses_are_allowed():
    assert outside.check_target("8.8.8.8") == "8.8.8.8"
    assert outside.check_target("::ffff:8.8.8.8") == "8.8.8.8"


def response(body, status=200, content_type="text/plain"):
    return {"status": status, "headers": {"content-type": content_type}, "body": body.encode()}


def test_env_file_detection_keeps_names_never_values():
    found = outside.env_exposure(response("DB_PASSWORD=hunter2\nAPI_KEY=abc123\n# comment\nDEBUG=1\n"))
    assert found == {"exposed": True, "count": 3, "names": ["API_KEY", "DB_PASSWORD", "DEBUG"]}
    assert "hunter2" not in repr(found) and "abc123" not in repr(found)


@pytest.mark.parametrize("resp", [
    response("<!doctype html><html><body>App</body></html>", content_type="text/html"),   # a single-page app
    response("Not found", status=404),
    response("Hello there, this is a normal text page.\nNothing to see.\n"),
    None,
])
def test_env_file_detection_has_no_false_alarms(resp):
    assert outside.env_exposure(resp) is None


def test_git_folder_detection():
    assert outside.git_exposure(response("ref: refs/heads/main\n")) == {"exposed": True}
    assert outside.git_exposure(response("a" * 40)) == {"exposed": True}
    assert outside.git_exposure(response("<html>home</html>", content_type="text/html")) is None


@pytest.fixture
def local_listener():
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(4)
    port = server.getsockname()[1]

    def serve():
        try:
            while True:
                conn, _ = server.accept()
                try:
                    conn.settimeout(2)
                    if conn.recv(64).startswith(b"PING"):
                        conn.sendall(b"+PONG\r\n")
                except OSError:
                    pass
                finally:
                    conn.close()
        except OSError:
            pass

    threading.Thread(target=serve, daemon=True).start()
    yield port
    server.close()


def test_port_probe_and_redis_ping(local_listener):
    assert outside.probe_port("127.0.0.1", local_listener) == "open"
    assert outside.redis_auth("127.0.0.1", local_listener) == "none"


def test_closed_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()                              # nothing listens there now
    assert outside.probe_port("127.0.0.1", port) == "closed"


def test_full_scan_refuses_private_targets_without_the_test_switch():
    with pytest.raises(outside.ScanRefused):
        outside.scan("127.0.0.1")


# ---------------------------------------------------------------- v1.0: listings, Django debug, Flask debugger

@pytest.mark.parametrize("body", [
    "<html>\r\n<head><title>Index of /</title></head>\r\n<body>\r\n<h1>Index of /</h1><hr><pre>",      # nginx
    '<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN"><html><head><title>Index of /</title>',   # Apache
    "<!DOCTYPE HTML>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
    "<title>Directory listing for /</title>",                                                       # python
    '<html><head><title>/</title></head><body><header><div class="breadcrumbs">Folder Path</div>',    # Caddy
], ids=["nginx", "apache", "python-http-server", "caddy"])
def test_directory_listings_are_recognised(body):
    assert outside.directory_listing(response(body, content_type="text/html")) is True


@pytest.mark.parametrize("resp", [
    response("<html><head><title>My portfolio</title></head><body>Index of my projects</body></html>",
             content_type="text/html"),
    response("<title>Index of /</title>", status=403, content_type="text/html"),
    None,
])
def test_directory_listing_has_no_false_alarms(resp):
    assert outside.directory_listing(resp) is False


DJANGO_404 = """<!DOCTYPE html><html lang="en"><head><title>Page not found at /servershield-check-404</title></head>
<body><div id="explanation">
    <p>
      You’re seeing this error because you have <code>DEBUG = True</code> in
      your Django settings file. Change that to <code>False</code>, and Django
      will display a standard 404 page.
    </p>
  </div></body></html>"""
DJANGO_ROCKET = ('<p>You are seeing this page because <a href="https://docs.djangoproject.com/en/5.2/ref/settings/'
                 '#debug" target="_blank" rel="noopener">DEBUG=True</a> is in your settings file and you have not '
                 'configured any URLs.</p><p>Django</p>')


# The top of Django's debug error page (here a 400 "DisallowedHost"), as far as the scanner reads it.
DJANGO_ERROR_TOP = """<!DOCTYPE html><html lang="en"><head><title>DisallowedHost
          at /servershield-check-404</title><style>""" + "body { }\n" * 400 + """</style></head><body>
<div id="summary"><h1>DisallowedHost at /servershield-check-404</h1>
<pre class="exception_value">Invalid HTTP_HOST header: '203.0.113.7'.</pre>
<table class="meta"><tr><th scope="row">Request Method:</th><td>GET</td></tr>
<tr><th scope="row">Django Version:</th><td>5.2.20</td></tr>
<tr><th scope="row">Exception Type:</th><td>DisallowedHost</td></tr>"""


@pytest.mark.parametrize("body,status", [(DJANGO_404, 404), (DJANGO_ERROR_TOP, 400), (DJANGO_ROCKET, 200)],
                         ids=["debug-404", "debug-error-page", "install-worked-page"])
def test_django_debug_pages_are_recognised(body, status):
    assert outside.django_debug(response(body, status=status, content_type="text/html")) is True


@pytest.mark.parametrize("body", [
    "<h1>Not Found</h1><p>The requested resource was not found on this server.</p>",         # DEBUG = False
    "<article>Tip: never deploy Django with DEBUG = True in production.</article>",           # a blog post
    "<h1>Bad Request (400)</h1>",                                                              # DEBUG = False
], ids=["normal-404", "blog-post", "normal-400"])
def test_django_debug_has_no_false_alarms(body):
    assert outside.django_debug(response(body, status=404, content_type="text/html")) is False


def test_dev_servers_are_named_from_their_server_header():
    assert outside.dev_server_name({"headers": {"server": "Werkzeug/3.1.9 Python/3.13.1"}}) == \
        "Flask's development server"
    assert outside.dev_server_name({"headers": {"server": "SimpleHTTP/0.6 Python/3.12.3"}}) == "python -m http.server"
    assert outside.dev_server_name({"headers": {"server": "nginx/1.24.0"}}) is None
    assert outside.dev_server_name(None) is None


@pytest.fixture
def flask_debug_server():
    """A real Flask app in debug mode, as a student would run it with app.run(debug=True)."""
    from flask import Flask
    from werkzeug.debug import DebuggedApplication
    from werkzeug.serving import make_server

    app = Flask("student_app")
    app.add_url_rule("/", "home", lambda: "hello")
    server = make_server("127.0.0.1", 0, DebuggedApplication(app, evalex=True), threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_port
    server.shutdown()


def test_flask_debugger_console_is_found_even_when_it_checks_the_host(flask_debug_server, monkeypatch):
    port = flask_debug_server
    # Asked for by a domain name, Werkzeug 3.0.3+ refuses the console; a stranger who says "Host: localhost"
    # still gets it. The check must see what that stranger sees.
    assert outside.werkzeug_console(outside.fetch("127.0.0.1", port, False, "example.test", "/console")) is None
    assert outside.debugger_check("127.0.0.1", port, False, "example.test") == {"pin_off": False}

    monkeypatch.setattr(outside, "WEB_PORTS_HTTP", (port,))
    site = outside.web_checks("127.0.0.1", None, {port})["sites"][0]
    assert site["debugger"] == {"pin_off": False}
    assert site["dev_server"] == "Flask's development server"
    assert site["listing"] is False and site["django_debug"] is False and site["env"] is None
    assert "SECRET" not in repr(site)                     # the console page's secret is never kept


def test_a_normal_site_has_no_debugger(local_listener):
    assert outside.debugger_check("127.0.0.1", local_listener, False, None) is None


# ---------------------------------------------------------------- v1.1: leaked files, admin pages, open services

MYSQLDUMP = """-- MySQL dump 10.13  Distrib 8.0.40, for Linux (x86_64)
--
-- Host: localhost    Database: shop
-- ------------------------------------------------------
DROP TABLE IF EXISTS `users`;
CREATE TABLE `users` (`id` int NOT NULL AUTO_INCREMENT, `email` varchar(255));
"""
PG_DUMP = """--
-- PostgreSQL database dump
--
CREATE TABLE public.users (id integer NOT NULL, email text);
COPY public.users (id, email) FROM stdin;
"""


@pytest.mark.parametrize("body", [MYSQLDUMP, PG_DUMP, "BEGIN TRANSACTION;\nCREATE TABLE t (a);\nINSERT INTO \"t\" VALUES(1);\n"],
                         ids=["mysqldump", "pg_dump", "sqlite"])
def test_database_backups_are_recognised(body):
    assert outside.sql_dump(response(body, content_type="application/sql")) == {}


@pytest.mark.parametrize("resp", [
    response("<!doctype html><html><body>App</body></html>", content_type="text/html"),   # a single-page app
    response("CREATE TABLE is explained in chapter 3.", content_type="text/plain"),
    response("-- MySQL dump", status=404),
], ids=["single-page-app", "text-mentioning-sql", "not-found"])
def test_database_backup_detection_has_no_false_alarms(resp):
    assert outside.sql_dump(resp) is None


def test_sftp_settings_note_a_password_but_never_keep_it():
    found = outside.sftp_settings(response('// my settings\n{"host": "203.0.113.5", "username": "me", '
                                           '"password": "hunter2", "remotePath": "/var/www"}'))
    assert found == {"password": True} and "hunter2" not in repr(found)
    assert outside.sftp_settings(response('{"host": "h", "username": "me", "privateKeyPath": "~/.ssh/id"}')) == \
        {"password": False}
    assert outside.sftp_settings(response('{"name": "package", "version": "1.0"}')) is None
    assert outside.sftp_settings(response("<html>home</html>", content_type="text/html")) is None


def test_other_leaky_pages_are_recognised():
    assert outside.phpinfo_page(response("<title>PHP 8.3.6 - phpinfo()</title><h1>PHP Version 8.3.6</h1>")) == {}
    assert outside.ds_store({"status": 200, "headers": {}, "body": b"\x00\x00\x00\x01Bud1\x00\x00"}) == {}
    assert outside.apache_status(response("<h1>Apache Server Status for example.com</h1>")) == {}
    assert outside.db_admin_page(response('<input name="pma_username"> phpMyAdmin')) == {"name": "phpMyAdmin"}
    assert outside.db_admin_page(response("<title>Login - Adminer</title><select name='auth[driver]'>")) == \
        {"name": "Adminer"}
    for detect in (outside.phpinfo_page, outside.ds_store, outside.apache_status, outside.db_admin_page):
        assert detect(response("<html><title>My shop</title></html>", content_type="text/html")) is None


def serve(handler):
    from http.server import ThreadingHTTPServer
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    return server


@pytest.fixture
def leaky_site(tmp_path):
    """A website folder with the files students leave behind, served by Python's own web server."""
    import functools
    import sqlite3
    from http.server import SimpleHTTPRequestHandler

    db = sqlite3.connect(":memory:")
    db.executescript("CREATE TABLE users (email TEXT); INSERT INTO users VALUES ('a@example.com');")
    (tmp_path / "backup.sql").write_text("\n".join(db.iterdump()))
    (tmp_path / ".vscode").mkdir()
    (tmp_path / ".vscode" / "sftp.json").write_text('{"host": "h", "username": "u", "password": "FAKE"}')
    (tmp_path / ".DS_Store").write_bytes(b"\x00\x00\x00\x01Bud1" + b"\x00" * 16)
    (tmp_path / "phpinfo.php").write_text("<title>PHP 8.3.6 - phpinfo()</title><h1>PHP Version 8.3.6</h1>")
    (tmp_path / "adminer.php").write_text("<title>Login - Adminer</title><select name='auth[driver]'></select>")
    (tmp_path / "server-status").write_text("<h1>Apache Server Status for example.com</h1>")
    (tmp_path / "index.html").write_text("<html><body>My project</body></html>")
    handler = functools.partial(SimpleHTTPRequestHandler, directory=str(tmp_path))
    handler.log_message = lambda *args: None
    server = serve(handler)
    yield server.server_port
    server.shutdown()


@pytest.fixture
def single_page_app():
    """A site that answers EVERY address with its home page (many JavaScript apps do this)."""
    from http.server import BaseHTTPRequestHandler

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"<!doctype html><html><head><title>App</title></head><body><div id=root></div></body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = serve(Handler)
    yield server.server_port
    server.shutdown()


def test_leaked_files_are_found_on_a_real_web_server(leaky_site, monkeypatch):
    monkeypatch.setattr(outside, "WEB_PORTS_HTTP", (leaky_site,))
    site = outside.web_checks("127.0.0.1", None, {leaky_site})["sites"][0]
    assert set(site["leaks"]) == {"sql_dump", "sftp_settings", "ds_store", "phpinfo", "server_status", "db_admin"}
    assert site["leaks"]["sftp_settings"] == {"path": "/.vscode/sftp.json", "password": True}
    assert site["leaks"]["db_admin"] == {"path": "/adminer.php", "name": "Adminer"}
    assert "FAKE" not in repr(site) and "a@example.com" not in repr(site)


def test_a_site_that_answers_everything_raises_no_false_alarms(single_page_app, monkeypatch):
    monkeypatch.setattr(outside, "WEB_PORTS_HTTP", (single_page_app,))
    site = outside.web_checks("127.0.0.1", None, {single_page_app})["sites"][0]
    assert site["leaks"] == {} and site["env"] is None and site["git"] is None
    assert site["listing"] is False and site["django_debug"] is False and site["debugger"] is None


@pytest.fixture
def open_services():
    """Stand-ins that answer like Memcached, Elasticsearch 7 (no security) and a Docker API without TLS."""
    import json as _json
    from http.server import BaseHTTPRequestHandler

    def json_server(routes):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                body = _json.dumps(routes.get(self.path, {"error": "not found"})).encode()
                self.send_response(200 if self.path in routes else 404)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass
        return serve(Handler)

    es = json_server({"/": {"cluster_name": "elasticsearch", "version": {"number": "7.17.9"},
                            "tagline": "You Know, for Search"}})
    docker = json_server({"/version": {"Version": "27.3.1", "ApiVersion": "1.47"}})
    memcached = socket.socket()
    memcached.bind(("127.0.0.1", 0))
    memcached.listen(2)

    def answer():
        try:
            while True:
                conn, _ = memcached.accept()
                with conn:
                    if conn.recv(64).startswith(b"version"):
                        conn.sendall(b"VERSION 1.6.24\r\n")
        except OSError:
            pass

    threading.Thread(target=answer, daemon=True).start()
    yield {"elasticsearch": es.server_port, "docker": docker.server_port, "memcached": memcached.getsockname()[1]}
    es.shutdown()
    docker.shutdown()
    memcached.close()


def test_services_that_answer_strangers_are_found(open_services):
    assert outside.memcached_answers("127.0.0.1", open_services["memcached"]) == {"auth": "none", "version": "1.6.24"}
    assert outside.elasticsearch_answers("127.0.0.1", open_services["elasticsearch"]) == \
        {"auth": "none", "version": "7.17.9"}
    assert outside.docker_answers("127.0.0.1", open_services["docker"]) == {"auth": "none", "version": "27.3.1"}


def test_a_normal_web_server_is_not_mistaken_for_a_service(single_page_app):
    assert outside.elasticsearch_answers("127.0.0.1", single_page_app)["auth"] == "unknown"
    assert outside.docker_answers("127.0.0.1", single_page_app)["auth"] == "unknown"


def test_metrics_and_actuator_endpoints_are_detected(monkeypatch):
    from http.server import BaseHTTPRequestHandler
    import json as _json

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/metrics":
                body = b"# HELP http_requests_total Total requests\n# TYPE http_requests_total counter\nhttp_requests_total 5\n"
                ctype = "text/plain"
                code = 200
            elif self.path == "/actuator/env":
                body = _json.dumps({"activeProfiles": ["prod"], "propertySources": []}).encode()
                ctype = "application/json"
                code = 200
            else:
                body = b"<html><body>OK</body></html>"
                ctype = "text/html"
                code = 200
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = serve(Handler)
    try:
        monkeypatch.setattr(outside, "WEB_PORTS_HTTP", (server.server_port,))
        site = outside.web_checks("127.0.0.1", None, {server.server_port})["sites"][0]
        assert set(site["leaks"]) == {"metrics", "actuator"}
    finally:
        server.shutdown()

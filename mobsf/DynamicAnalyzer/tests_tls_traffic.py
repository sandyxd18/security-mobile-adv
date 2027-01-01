"""Tests for attributing proxy traffic in the TLS/SSL tests."""
from django.test import SimpleTestCase

from mobsf.DynamicAnalyzer.views.android.tests_tls import (
    MAX_HOSTS,
    app_hosts,
    record_traffic,
)


def request(line, headers='', body=''):
    """One entry as mitm_capture.py writes it."""
    return (f'========\nREQUEST\n========\n{line} HTTP/1.1\n{headers}'
            f'{body}=========\nRESPONSE\n=========\nHTTP/1.1 200 OK\n')


class AppHostsTests(SimpleTestCase):

    def test_hosts_are_split_by_scheme(self):
        data = (request('GET https://api.example.com/v1')
                + request('POST http://plain.example.com:8080/login'))
        self.assertEqual(app_hosts(data), {
            'https': ['api.example.com'], 'http': ['plain.example.com']})

    def test_android_system_traffic_is_not_the_app(self):
        data = ''.join(request(f'GET {url}') for url in (
            'https://www.google.com/generate_204',
            'https://android.googleapis.com/auth',
            'https://eyckavatar-pa.googleapis.com/x',
            'http://connectivitycheck.gstatic.com/generate_204'))
        self.assertEqual(app_hosts(data), {'https': [], 'http': []})

    def test_a_lookalike_domain_is_not_a_system_host(self):
        data = (request('GET https://notgoogle.com/')
                + request('GET https://google.com.evil.example/'))
        self.assertEqual(app_hosts(data)['https'],
                         ['google.com.evil.example', 'notgoogle.com'])

    def test_urls_in_headers_and_bodies_are_ignored(self):
        data = request(
            'GET https://www.google.com/',
            headers='Referer: GET https://header.example.com/\n',
            body="\n\nb'GET https://body.example.com/'\n")
        self.assertEqual(app_hosts(data)['https'], [])

    def test_hosts_from_the_app_are_untrusted(self):
        many = ''.join(
            request(f'GET https://h{i}.example.com/') for i in range(200))
        self.assertEqual(len(app_hosts(many)['https']), MAX_HOSTS)
        odd = request('GET https://<img src=x>/') + request('GET https:///')
        self.assertEqual(app_hosts(odd)['https'], [])

    def test_no_traffic(self):
        self.assertEqual(app_hosts(''), {'https': [], 'http': []})


class RecordTrafficTests(SimpleTestCase):

    def status(self):
        return {'tls_misconfigured': False, 'has_cleartext': False,
                'hosts': {}}

    def test_system_traffic_leaves_the_test_negative(self):
        status = self.status()
        record_traffic(
            status, 'tls_misconfigured',
            request('GET https://www.google.com/generate_204')
            + request('GET http://www.google.com/gen_204'))
        self.assertEqual(status, self.status())

    def test_app_traffic_is_positive_and_names_the_host(self):
        status = self.status()
        record_traffic(status, 'tls_misconfigured',
                       request('GET https://api.example.com/')
                       + request('GET http://plain.example.com/'))
        self.assertTrue(status['tls_misconfigured'])
        self.assertTrue(status['has_cleartext'])
        self.assertEqual(status['hosts'], {
            'tls_misconfigured': ['api.example.com'],
            'has_cleartext': ['plain.example.com']})

    def test_cleartext_hosts_add_up_over_the_tests(self):
        status = self.status()
        for host in ('b.example.com', 'a.example.com', 'b.example.com'):
            record_traffic(status, 'tls_misconfigured',
                           request(f'GET http://{host}/'))
        self.assertEqual(status['hosts']['has_cleartext'],
                         ['a.example.com', 'b.example.com'])

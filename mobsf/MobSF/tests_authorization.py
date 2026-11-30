# -*- coding: utf_8 -*-
"""Tests for staff-only user management views."""
from types import SimpleNamespace

from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied
from django.http import HttpResponse
from django.test import (
    RequestFactory,
    SimpleTestCase,
    TestCase,
    override_settings,
)

from mobsf.MobSF.security import staff_required
from mobsf.MobSF.views.authorization import (
    VIEWER_GROUP,
    create_authorization_roles,
)


class StaffRequiredDecoratorTests(SimpleTestCase):

    def _call(self, **user):
        request = RequestFactory().get('/')
        request.user = SimpleNamespace(**user)
        return staff_required(lambda r: HttpResponse('ok'))(request)

    def test_active_staff_passes(self):
        resp = self._call(is_active=True, is_staff=True)
        self.assertEqual(resp.content, b'ok')

    def test_non_staff_is_denied(self):
        with self.assertRaises(PermissionDenied):
            self._call(is_active=True, is_staff=False)

    def test_inactive_staff_is_denied(self):
        with self.assertRaises(PermissionDenied):
            self._call(is_active=False, is_staff=True)


@override_settings(DISABLE_AUTHENTICATION=False)
class StaffRequiredViewTests(TestCase):

    @classmethod
    def setUpTestData(cls):
        create_authorization_roles()
        users = get_user_model()
        cls.staff = users.objects.create_user(
            'staff-user', password='unused-staff-pw', is_staff=True)
        cls.viewer = users.objects.create_user(
            'viewer-user', password='unused-viewer-pw')
        cls.viewer.groups.add(
            cls.viewer.groups.model.objects.get(name=VIEWER_GROUP))

    def test_anonymous_is_sent_to_login(self):
        resp = self.client.get('/users/')
        self.assertEqual(resp.status_code, 302)
        self.assertIn('/login/', resp['Location'])

    def test_non_staff_gets_403(self):
        self.client.force_login(self.viewer)
        self.assertEqual(self.client.get('/users/').status_code, 403)
        self.assertEqual(self.client.get('/create_user/').status_code, 403)
        resp = self.client.post('/delete_user/', {'username': 'staff-user'})
        self.assertEqual(resp.status_code, 403)
        self.assertTrue(
            get_user_model().objects.filter(username='staff-user').exists())

    def test_staff_can_open_user_management(self):
        self.client.force_login(self.staff)
        resp = self.client.get('/users/')
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'viewer-user')

"""Read-only views of the pipeline database.

The tables are created and written by pipeline/mobsec/db.py. The models are
unmanaged, list only the columns the dashboard needs, and must follow that
schema (tests_dashboard.py fills them through mobsec.db to check it).
"""
from django.db import models


class Application(models.Model):
    name = models.TextField()
    package = models.TextField()

    class Meta:
        """Existing table, never migrated by Django."""

        managed = False
        db_table = 'applications'


class TestResult(models.Model):
    application = models.ForeignKey(
        Application, models.DO_NOTHING, related_name='results')
    build_number = models.TextField()
    commit_sha = models.TextField()
    apk_sha256 = models.TextField()
    mobsf_hash = models.TextField()
    started_at = models.TextField()
    finished_at = models.TextField()
    duration_s = models.FloatField()
    status = models.TextField()
    sast_status = models.TextField()
    dast_status = models.TextField()
    security_score = models.IntegerField()
    raw_findings = models.IntegerField()
    total_findings = models.IntegerField()
    critical = models.IntegerField()
    high = models.IntegerField()
    medium = models.IntegerField()
    low = models.IntegerField()
    prioritization_model = models.TextField()

    class Meta:
        """Existing table, never migrated by Django."""

        managed = False
        db_table = 'test_results'


class Vulnerability(models.Model):
    test_result = models.ForeignKey(
        TestResult, models.DO_NOTHING, related_name='vulnerabilities')
    fingerprint = models.TextField()
    title = models.TextField()
    description = models.TextField()
    source = models.TextField()
    severity = models.TextField()
    cwe = models.TextField()
    owasp_mobile = models.TextField()
    masvs = models.TextField()
    locations = models.TextField()
    evidence = models.TextField()
    cvss_vector = models.TextField()
    cvss_score = models.FloatField()
    cvss_rating = models.TextField()

    class Meta:
        """Existing table, never migrated by Django."""

        managed = False
        db_table = 'vulnerabilities'


class ValidationResult(models.Model):
    vulnerability = models.ForeignKey(
        Vulnerability, models.DO_NOTHING, related_name='validations')
    status = models.TextField()
    validator = models.TextField()
    notes = models.TextField()
    validated_at = models.TextField()

    class Meta:
        """Existing table, never migrated by Django."""

        managed = False
        db_table = 'validation_results'


class RiskScore(models.Model):
    vulnerability = models.ForeignKey(
        Vulnerability, models.DO_NOTHING, related_name='risk_scores')
    model = models.TextField()
    score = models.FloatField()
    rank = models.IntegerField()

    class Meta:
        """Existing table, never migrated by Django."""

        managed = False
        db_table = 'risk_scores'


class StageRecord(models.Model):
    test_result = models.ForeignKey(
        TestResult, models.DO_NOTHING, related_name='stages')
    stage = models.TextField()
    status = models.TextField()
    duration_s = models.FloatField()
    message = models.TextField()

    class Meta:
        """Existing table, never migrated by Django."""

        managed = False
        db_table = 'test_history'


class RetestResult(models.Model):
    test_result = models.ForeignKey(
        TestResult, models.DO_NOTHING, related_name='retests')
    fingerprint = models.TextField()
    title = models.TextField()
    status = models.TextField()

    class Meta:
        """Existing table, never migrated by Django."""

        managed = False
        db_table = 'retest_results'

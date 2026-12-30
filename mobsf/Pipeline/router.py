"""Send the dashboard models to the pipeline's own SQLite file."""


class PipelineRouter:
    """Reads go to the 'pipeline' database; MobSF never migrates it.

    The file is opened with mode=ro (see settings.DATABASES), so a write
    fails even if some code tried one.
    """

    label = 'Pipeline'
    alias = 'pipeline'

    def db_for_read(self, model, **hints):
        if model._meta.app_label == self.label:  # noqa: SF01
            return self.alias
        return None

    db_for_write = db_for_read

    def allow_migrate(self, db, app_label, **hints):
        if db == self.alias or app_label == self.label:
            return False
        return None

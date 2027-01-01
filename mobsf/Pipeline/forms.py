"""Filters of the findings page."""
from django import forms

from mobsf.Pipeline.report import SOURCES, VALIDATION


class FindingFilterForm(forms.Form):
    q = forms.CharField(max_length=100, required=False)
    status = forms.ChoiceField(
        choices=(('', 'Status: semua'), *VALIDATION), required=False)
    source = forms.ChoiceField(
        choices=(('', 'Sumber: semua'), *SOURCES), required=False)

    def apply(self, findings):
        """Return the findings that match; all of them when invalid."""
        if not self.is_valid():
            return findings
        query = self.cleaned_data['q'].casefold()
        status = self.cleaned_data['status']
        source = self.cleaned_data['source']
        return [
            f for f in findings
            if (not status or f['status'] == status)
            and (not source or f['source'] == source)
            and (not query or query in ' '.join(
                (f['title'], f['cwe'], *f['locations'])).casefold())]

"""Finding model, Swing table model, and a severity-colouring cell renderer."""

from java.awt import Color
from java.text import SimpleDateFormat
from java.util import Date
from javax.swing.table import AbstractTableModel, DefaultTableCellRenderer

COLUMNS = ["Time", "Severity", "Confidence", "Method", "Status", "Host", "Title"]

_SEVERITY_COLORS = {
    "critical": Color(0xB0, 0x00, 0x20),
    "high": Color(0xD9, 0x53, 0x4F),
    "medium": Color(0xE0, 0x9F, 0x3E),
    "low": Color(0x4C, 0x84, 0xC4),
    "info": Color(0x6C, 0x75, 0x7D),
}

_TIME_FORMAT = SimpleDateFormat("HH:mm:ss")


class Finding(object):
    def __init__(self, severity, confidence, title, detail, evidence,
                 method, status, host, url):
        self.severity = severity or "info"
        self.confidence = confidence or "low"
        self.title = title or "(untitled)"
        self.detail = detail or ""
        self.evidence = evidence or ""
        self.method = method or ""
        self.status = status or ""
        self.host = host or ""
        self.url = url or ""
        self.time = _TIME_FORMAT.format(Date())

    def detail_text(self):
        lines = [
            "Title:      %s" % self.title,
            "Severity:   %s" % self.severity,
            "Confidence: %s" % self.confidence,
            "Endpoint:   %s %s" % (self.method, self.url),
            "Status:     %s" % self.status,
            "",
            "Explanation:",
            self.detail,
        ]
        if self.evidence:
            lines += ["", "Evidence:", self.evidence]
        return "\n".join(lines)


class FindingsTableModel(AbstractTableModel):
    def __init__(self):
        self._rows = []

    # AbstractTableModel API
    def getRowCount(self):
        return len(self._rows)

    def getColumnCount(self):
        return len(COLUMNS)

    def getColumnName(self, index):
        return COLUMNS[index]

    def getValueAt(self, row, col):
        finding = self._rows[row]
        return (
            finding.time,
            finding.severity,
            finding.confidence,
            finding.method,
            finding.status,
            finding.host,
            finding.title,
        )[col]

    # helpers (call on the EDT)
    def add(self, finding):
        self._rows.append(finding)
        index = len(self._rows) - 1
        self.fireTableRowsInserted(index, index)

    def get(self, row):
        if 0 <= row < len(self._rows):
            return self._rows[row]
        return None

    def clear(self):
        count = len(self._rows)
        if count:
            self._rows = []
            self.fireTableRowsDeleted(0, count - 1)


class SeverityCellRenderer(DefaultTableCellRenderer):
    """Colours the Severity column by level."""

    def getTableCellRendererComponent(self, table, value, selected, focused, row, col):
        component = DefaultTableCellRenderer.getTableCellRendererComponent(
            self, table, value, selected, focused, row, col
        )
        if not selected:
            color = _SEVERITY_COLORS.get(str(value).lower())
            component.setForeground(color if color else Color.BLACK)
        return component

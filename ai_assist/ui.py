"""The 'AI Analyzer' Burp tab: configuration controls + findings table."""

import threading

from java.awt import BorderLayout, Dimension, FlowLayout, Font
from javax.swing import (
    BorderFactory, BoxLayout, JButton, JCheckBox, JComboBox, JLabel, JPanel,
    JScrollPane, JSplitPane, JTable, JTextArea, JTextField, ListSelectionModel,
)
from javax.swing.event import ListSelectionListener
from javax.swing.table import TableRowSorter

from ai_assist import config as config_module
from ai_assist import llm
from ai_assist.findings import FindingsTableModel, SeverityCellRenderer


def _row(label_text, component):
    panel = JPanel(FlowLayout(FlowLayout.LEFT, 6, 2))
    label = JLabel(label_text)
    label.setPreferredSize(Dimension(120, 24))
    panel.add(label)
    panel.add(component)
    return panel


class AnalyzerTab(ListSelectionListener):
    def __init__(self, extender):
        self._extender = extender
        self.table_model = FindingsTableModel()
        self._build()

    # ----- construction ----------------------------------------------------

    def _build(self):
        config = self._extender.config

        self._enabled = JCheckBox("Enable analysis", config.enabled)
        self._in_scope = JCheckBox("In-scope only", config.in_scope_only)
        self._proxy_only = JCheckBox("Proxy traffic only", config.proxy_only)

        self._model = JComboBox(config_module.MODEL_CHOICES)
        self._model.setEditable(True)
        self._model.setSelectedItem(config.model)

        self._min_conf = JComboBox(config_module.CONFIDENCE_LEVELS)
        self._min_conf.setSelectedItem(config.min_confidence)

        self._max_tokens = JTextField(str(config.max_tokens), 6)
        self._max_body = JTextField(str(config.max_body_chars), 6)

        self._api_key = JTextField(24)
        if config.api_key_source == "environment":
            self._api_key.setText("(using ANTHROPIC_API_KEY)")
            self._api_key.setEnabled(False)
        else:
            self._api_key.setText(config.api_key)

        save_button = JButton("Save settings", actionPerformed=self._on_save)
        test_button = JButton("Test connection", actionPerformed=self._on_test)
        clear_button = JButton("Clear findings", actionPerformed=self._on_clear)
        self._status = JLabel("API key source: %s" % config.api_key_source)

        controls = JPanel()
        controls.setLayout(BoxLayout(controls, BoxLayout.Y_AXIS))
        controls.setBorder(BorderFactory.createTitledBorder("Configuration"))
        controls.add(_row("Toggles:", self._toggle_row()))
        controls.add(_row("Model:", self._model))
        controls.add(_row("Min confidence:", self._min_conf))
        controls.add(_row("Max tokens:", self._max_tokens))
        controls.add(_row("Max body chars:", self._max_body))
        controls.add(_row("API key:", self._api_key))
        controls.add(_row("", self._button_row(save_button, test_button, clear_button)))
        controls.add(_row("Status:", self._status))

        # Findings table
        self._table = JTable(self.table_model)
        self._table.setAutoCreateRowSorter(False)
        sorter = TableRowSorter(self.table_model)
        self._table.setRowSorter(sorter)
        self._table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION)
        self._table.getColumnModel().getColumn(1).setCellRenderer(SeverityCellRenderer())
        self._table.getSelectionModel().addListSelectionListener(self)

        self._detail = JTextArea()
        self._detail.setEditable(False)
        self._detail.setLineWrap(True)
        self._detail.setWrapStyleWord(True)
        self._detail.setFont(Font("Monospaced", Font.PLAIN, 12))

        split = JSplitPane(
            JSplitPane.VERTICAL_SPLIT,
            JScrollPane(self._table),
            JScrollPane(self._detail),
        )
        split.setResizeWeight(0.6)

        self.component = JPanel(BorderLayout())
        self.component.add(controls, BorderLayout.NORTH)
        self.component.add(split, BorderLayout.CENTER)

    def _toggle_row(self):
        panel = JPanel(FlowLayout(FlowLayout.LEFT, 6, 0))
        panel.add(self._enabled)
        panel.add(self._in_scope)
        panel.add(self._proxy_only)
        return panel

    def _button_row(self, *buttons):
        panel = JPanel(FlowLayout(FlowLayout.LEFT, 6, 0))
        for button in buttons:
            panel.add(button)
        return panel

    # ----- events ----------------------------------------------------------

    def _apply_to_config(self):
        config = self._extender.config
        config.enabled = self._enabled.isSelected()
        config.in_scope_only = self._in_scope.isSelected()
        config.proxy_only = self._proxy_only.isSelected()
        config.model = str(self._model.getSelectedItem()).strip()
        config.min_confidence = str(self._min_conf.getSelectedItem())
        try:
            config.max_tokens = int(self._max_tokens.getText())
        except ValueError:
            pass
        try:
            config.max_body_chars = int(self._max_body.getText())
        except ValueError:
            pass
        if self._api_key.isEnabled():
            config.api_key = self._api_key.getText().strip()

    def _on_save(self, event):
        self._apply_to_config()
        self._extender.config.save()
        self._status.setText("Settings saved.")

    def _on_clear(self, event):
        self.table_model.clear()
        self._detail.setText("")

    def _on_test(self, event):
        self._apply_to_config()
        self._status.setText("Testing connection...")

        def worker():
            ok, message = llm.ping(self._extender.config)
            self._status.setText(("OK: " if ok else "FAILED: ") + message)

        thread = threading.Thread(target=worker)
        thread.setDaemon(True)
        thread.start()

    def valueChanged(self, event):
        if event.getValueIsAdjusting():
            return
        view_row = self._table.getSelectedRow()
        if view_row < 0:
            return
        model_row = self._table.convertRowIndexToModel(view_row)
        finding = self.table_model.get(model_row)
        if finding is not None:
            self._detail.setText(finding.detail_text())
            self._detail.setCaretPosition(0)

from __future__ import annotations

from string import Template

TYPOGRAPHY = {
    "body": 13, "secondary": 12, "table_header": 12, "page_title": 21,
    "page_subtitle": 13, "section_title": 15, "health": 24, "number": 26,
    "priority_number": 25, "risk_badge": 12, "navigation": 13,
    "navigation_group": 11, "context_value": 14, "risk_title": 17,
    "detail_heading": 17, "button": 14, "asset_number": 21, "table_body":14,
}
SIZES = {
    "page_margin": 24, "card_padding": 16, "card_gap": 14,
    "navigation_row": 34, "navigation_compact": 31, "navigation_group": 12,
    "navigation_icon": 16, "navigation_icon_gap": 9, "context_height": 36,
    "table_header": 30, "table_row": 34, "cell_padding": 12,
    "primary_button": 34, "secondary_button": 34, "input": 34,
    "badge_width": 34, "badge_height": 22, "detail_gap": 20,
    "sidebar": 228, "top_bar": 48, "page_top": 14, "title_strip_width": 3,
    "title_strip_height": 28, "home_gap": 2, "home_top": 4, "home_bottom": 24,
    "conclusion_height": 140, "conclusion_divider": 96, "task_icon": 38,
    "task_height": 104, "section_gap": 4, "field_padding_y": 4,
    "primary_padding_x": 20, "navigation_group_later": 38, "navigation_group_compact": 28,
    "brand_font": 16, "brand_subtitle": 13, "cell_icon_margin": 8,
    "issues_grade_share":0.07,"issues_title_share":0.22,"issues_objects_share":0.15,
    "number_pair_gap":8,"number_group_gap":32,"asset_pair_gap":8,"asset_group_gap":24,
    "recent_time_width":180,"examples_value_share":0.56,
    "page_tabs_height":36,"key_value_row":34,"asset_row":38,"risk_row":56,
    "detail_panel_padding":18,"nav_separator_gap":12,"nav_separator_width":1,
    "filter_combo_width":164,"filter_arrow_gap":12,"table_change_width":150,
    "status_dot_radius":3,"report_file_row":36,"compact_filter_threshold":760,"change_marker_height":28,
    "batch2_problem_height":112,"batch2_action_height":50,"batch2_step_icon":52,
    "batch2_upgrade_config_height":432,"batch2_card_icon":32,"batch2_fold_height":96,
    "batch2_logo_size":108,"batch2_result_height":208,"batch2_step_icon_radius":26,"navigation_line_top_gap":8,"step_outline_width":2,"step_connector_width":1,"mode_radio_size":16,"mode_radio_gap":10,"mode_radio_dot":4,"fold_arrow":20,
    "asset_table_shares":(.28,.25,.18,.15),"report_table_shares":(.20,.15,.25,.24,.16),"history_table_shares":(.12,.075,.27,.24,.20),
}


LIGHT = {'background': '#FAF7F3',
 'sidebar': '#FFFDFB',
 'surface': '#FFFFFF',
 'sunk': '#FCF8F3',
 'env': '#FFF4EA',
 'env_border': '#F4D8C1',
 'border': '#EBE2D8',
 'border_strong': '#D9CCC0',
 'text': '#1E1C1A',
 'subtext': '#55504B',
 'weak': '#837A72',
 'hover': '#F5EFE8',
 'selection': '#FFF1E5',
 'selected_text': '#C95E28',
 'selected_bar': '#E58149',
 'primary': '#0F766E',
 'primary_hover': '#0C5F59',
 'primary_soft': '#E6F7F5',
 'track': '#EDE6DE',
 'P1': '#DC2626',
 'P2': '#C85E24',
 'P3': '#2563EB',
 'success': '#0F766E',
 'neutral': '#78716C',
 'note': '#8A5A14',
 'P1_bg': '#FEF2F2',
 'P1_border': '#FECACA',
 'P2_bg': '#FFF4EA',
 'P2_border': '#F8D2AE',
 'P3_bg': '#EFF6FF',
 'P3_border': '#BFDBFE',
 'success_bg': '#ECFDF5',
 'success_border': '#A7F3D0',
 'neutral_bg': '#F4F0EB',
 'neutral_border': '#E4DCD3',
 'note_bg': '#FFF8EC',
 'note_border': '#F3DDB4',
 'button_text': '#FFFFFF',
 'P4': '#78716C',
 'plot': '#0F766E',
 'divider': '#EBE2D8',
 'surface_alt': '#FCF8F3',
 'danger': '#DC2626',
 'warning': '#C85E24',
 'scrollbar': '#D9CCC0',
 'scrollbar_hover': '#837A72',
 'change_new': '#C85E24',
 'change_closed': '#0F766E',
 'change_persistent': '#78716C'}
DARK = {'background': '#0B111E',
 'sidebar': '#0F1726',
 'surface': '#151F30',
 'sunk': '#111A29',
 'env': '#182538',
 'env_border': '#263952',
 'border': '#223047',
 'border_strong': '#324461',
 'text': '#F1F5F9',
 'subtext': '#94A3B8',
 'weak': '#64748B',
 'hover': '#1C2940',
 'selection': '#153642',
 'selected_text': '#2DD4BF',
 'selected_bar': '#2DD4BF',
 'primary': '#0D9488',
 'primary_hover': '#14B8A6',
 'primary_soft': '#153642',
 'track': '#223047',
 'P1': '#F87171',
 'P2': '#F6A25E',
 'P3': '#7DD3FC',
 'success': '#34D399',
 'neutral': '#94A3B8',
 'note': '#FACC15',
 'P1_bg': '#342433',
 'P1_border': '#612C37',
 'P2_bg': '#373134',
 'P2_border': '#664939',
 'P3_bg': '#1A344A',
 'P3_border': '#204E6C',
 'success_bg': '#14353B',
 'success_border': '#13534C',
 'neutral_bg': '#242F40',
 'neutral_border': '#333F51',
 'note_bg': '#2A2E2C',
 'note_border': '#514825',
 'button_text': '#FFFFFF',
 'P4': '#94A3B8',
 'plot': '#0D9488',
 'divider': '#223047',
 'surface_alt': '#111A29',
 'danger': '#F87171',
 'warning': '#F6A25E',
 'scrollbar': '#324461',
 'scrollbar_hover': '#64748B',
 'change_new': '#F6A25E',
 'change_closed': '#34D399',
 'change_persistent': '#94A3B8'}

THEMES = {"dark": DARK, "light": LIGHT}
_current_theme = "light"
# Keep these mappings stable so imported references in painters stay live.
COLORS = dict(LIGHT)
STATUS_COLORS: dict[str, str] = {}


def current_theme() -> str:
    return _current_theme


def set_theme(name: str) -> str:
    global _current_theme, APP_STYLE
    _current_theme = name if name in THEMES else "light"
    COLORS.clear()
    COLORS.update(THEMES[_current_theme])
    STATUS_COLORS.clear()
    STATUS_COLORS.update({
        "available": COLORS["success"], "enabled": COLORS["success"], "success": COLORS["success"],
        "planned": COLORS["warning"], "warning": COLORS["warning"],
        "global": COLORS["P3"], "info": COLORS["P3"],
        "failed": COLORS["danger"], "danger": COLORS["danger"],
        "offline": COLORS["subtext"], "unknown": COLORS["subtext"],
        "running": COLORS["P3"], "cancelled": COLORS["subtext"],
        "change_new":COLORS["change_new"],"change_closed":COLORS["change_closed"],"change_persistent":COLORS["change_persistent"],
    })
    APP_STYLE = current_stylesheet()
    return APP_STYLE


def color_with_alpha(role: str, alpha: int) -> str:
    """Return Qt's ARGB notation for a translucent palette color."""
    return f"#{alpha:02x}{COLORS[role].lstrip('#')}"


_STYLE_TEMPLATE = Template("""
QMainWindow, QWidget {
    background: ${background};
    color: ${text};
    font-size: ${font_body}px;
}
QDialog#loginWindow {
    background: ${background};
}
QLabel, QCheckBox {
    background: transparent;
}
QFrame#topBar {
    background: ${surface};
    border-bottom: 1px solid ${border};
}
QFrame#sidebar {
    background: ${surface};
    border-right: 1px solid ${border};
}
QLabel#brandTitle {
    color: ${text};
    font-size: ${size_brand_font}px;
    font-weight: 700;
}
QLabel#brandSubtitle, QLabel#topSubtitle {
    color: ${subtext};
    font-size: ${size_brand_subtitle}px;
}
QListWidget#moduleNav {
    background: ${surface};
    border: none;
    outline: none;
    color: ${text};
    padding: 6px;
}
QListWidget#moduleNav::item {
    min-height: 34px;
    padding: 7px 10px;
    border-radius: 2px;
}
QListWidget#moduleNav::item:selected {
    background: ${selection};
    color: ${text};
    font-weight: 700;
}
QListWidget#moduleNav::item:hover:!selected {
    background: ${hover};
}
QScrollArea {
    background: transparent;
    border: none;
}
QScrollBar:vertical {
    background: ${background};
    width: 12px;
    margin: 4px 2px;
    border-radius: 2px;
}
QScrollBar::handle:vertical {
    background: ${scrollbar};
    min-height: 42px;
    border-radius: 2px;
}
QScrollBar::handle:vertical:hover { background: ${scrollbar_hover}; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical { background: transparent; }
QScrollBar:horizontal {
    background: ${background};
    height: 12px;
    margin: 2px 4px;
    border-radius: 2px;
}
QScrollBar::handle:horizontal {
    background: ${scrollbar};
    min-width: 42px;
    border-radius: 2px;
}
QScrollBar::handle:horizontal:hover { background: ${scrollbar_hover}; }
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width: 0; }
QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal { background: transparent; }
QFrame#pageCard, QFrame#infoCard, QFrame#sectionCard, QFrame#moduleCard, QFrame#homeCompactCard {
    background: ${surface};
    border: 1px solid ${border};
    border-radius: 2px;
}
QFrame#checkCard {
    background: ${surface};
    border: 1px solid ${border};
    border-radius: 4px;
}
QLabel[opsTone="primary"] { color: ${primary}; font-weight: 700; }
QLabel[opsTone="success"] { color: ${success}; font-weight: 700; }
QLabel[opsTone="warning"] { color: ${warning}; font-weight: 700; }
QLabel[opsTone="danger"] { color: ${danger}; font-weight: 700; }
QLabel[opsTone="subtext"] { color: ${subtext}; }
QLineEdit[opsModified="true"] { border: 1px solid ${warning}; }
QFrame#historyRow {
    background: ${surface};
    border: 0;
    border-bottom: 1px solid ${border};
    border-radius: 0;
}
QFrame#historyRow:hover { background: ${hover}; }
QLabel#historyChange { color: ${subtext}; font-size: 12px; }
QLabel#historyIssue { color: ${text}; font-size: 13px; font-weight: 700; }
QFrame#moduleCard:hover {
    border-color: ${subtext};
}
QFrame#batch2CardHeader { background: transparent; border: none; }
QFrame#batch2CardHeader:focus { border: 1px dotted ${subtext}; }
QLabel#batch2StateBadge { border: 1px solid ${border}; border-radius: 2px; padding: 4px 8px; }
QLabel#batch2RunState { font-size: ${font_health}px; font-weight: 700; color: ${text}; }
QFrame#batch2StepIcon { border: 2px solid ${border}; border-radius: ${size_batch2_step_icon_radius}px; background: ${surface}; }
QFrame#batch2StepIcon[stepStatus="running"] { border-color: ${success}; }
QFrame#batch2StepIcon[stepStatus="success"] { border-color: ${success}; background: ${selection}; }
QFrame#batch2StepIcon[stepStatus="failed"] { border-color: ${P1}; background: ${surface}; }
QLabel[stepStatus="running"], QLabel[stepStatus="success"] { color: ${primary}; }
QLabel[stepStatus="failed"] { color: ${P1}; }
QLabel#pageTitle {
    font-size: ${font_page_title}px;
    font-weight: 700;
    color: ${text};
}
QLabel#pageSubtitle {
    color: ${subtext};
    font-size: ${font_page_subtitle}px;
}
QLabel#sectionTitle {
    font-size: ${font_section_title}px;
    font-weight: 700;
    color: ${text};
}
QLabel#productionImpactInfo {
    background: ${surface};
    border: 1px solid ${subtext};
    border-radius: 2px;
    color: ${P3};
    font-weight: 800;
}
QLabel#cardTitle {
    font-size: ${font_section_title}px;
    font-weight: 700;
    color: ${text};
}
QLabel#metricValue {
    font-size: ${font_priority_number}px;
    font-weight: 700;
    color: ${text};
}
QLabel#heroMetricValue {
    font-size: 40px;
    font-weight: 900;
    color: ${text};
}
QLabel#dashboardHealthValue {
    font-size: ${font_health}px;
    font-weight: 700;
    color: ${text};
}
QLabel#previewNotice {
    color: ${P3};
    font-size: 12px;
    font-weight: 700;
}
QLabel#assetCount {
    color: ${text};
    font-size: ${font_asset_number}px;
    font-weight: 700;
}
QLabel#smallMetricValue {
    font-size: ${font_priority_number}px;
    font-weight: 700;
    color: ${text};
}
QLabel#loginError {
    color: ${danger};
}
QLabel#loginTitle {
    color: ${text};
    font-size: 28px;
    font-weight: 700;
}
QLabel#loginSubtitle { color: ${text}; font-size: ${font_body}px; }
QLabel#loginAccountHint, QLabel#loginVersion { color: ${subtext}; font-size: ${font_secondary}px; }
QLabel#loginFieldLabel {
    color: ${text};
    font-size: ${font_body}px;
    font-weight: 700;
}
QLineEdit#loginInput {
    background: ${surface};
    border: 1px solid ${border};
    border-radius: 2px;
    min-height: ${size_input_content}px;
    padding: ${size_field_padding_y}px 12px;
    font-size: ${font_body}px;
}
QLineEdit#loginInput:focus {
    border: 1px solid ${primary};
    background: ${surface};
}
QPushButton#loginPrimaryButton {
    background: ${primary};
    color: ${button_text};
    border: 1px solid ${primary};
    border-radius: 2px;
    font-size: ${font_button}px;
    font-weight: 700;
}
QPushButton#loginPrimaryButton:hover { background: ${primary_hover}; border-color: ${primary_hover}; }
QPushButton#loginPrimaryButton:pressed { background: ${primary_hover}; border-color: ${primary_hover}; }
QLabel#mutedText, QLabel#cardDescription {
    color: ${subtext};
    font-size: ${font_secondary}px;
}
QLabel[badgeType="risk"] {
    border-radius: 2px;
    padding: 0px 4px;
    font-size: ${font_risk_badge}px;
    font-weight: 700;
}
QLabel[badgeType="status"][status="available"], QLabel[badgeType="status"][status="enabled"], QLabel[badgeType="status"][status="success"] {
    background: transparent;
    color: ${success};
}
QLabel[badgeType="status"][status="planned"], QLabel[badgeType="status"][status="warning"] {
    background: transparent;
    color: ${warning};
}
QLabel[badgeType="status"][status="global"], QLabel[badgeType="status"][status="info"] {
    background: transparent;
    color: ${P3};
}
QLabel[badgeType="status"][status="failed"], QLabel[badgeType="status"][status="danger"] {
    background: transparent;
    color: ${danger};
}
QLabel[badgeType="status"][status="offline"], QLabel[badgeType="status"][status="unknown"] {
    background: transparent;
    color: ${subtext};
}
QPushButton {
    background: ${surface};
    border: 1px solid ${border};
    border-radius: 2px;
    min-height: ${size_secondary_button_content}px;
    padding: 0 16px;
    font-size: ${font_button}px;
    color: ${text};
}
QPushButton:hover {
    background: ${hover};
    border-color: ${subtext};
}
QPushButton:disabled {
    color: ${subtext};
    background: ${surface};
    border-color: ${border};
}
QPushButton#primaryButton {
    background: ${primary};
    color: ${button_text};
    border-color: ${primary};
    font-weight: 700;
    min-height: ${size_primary_button_content}px;
    padding: 0 20px;
}
QPushButton#primaryButton:hover {
    background: ${primary_hover};
    border-color: ${primary_hover};
}
QPushButton#quietButton {
    border: 0;
    background: transparent;
    color: ${text};
    padding: 4px 2px;
    text-align: left;
    min-height: 22px;
}
QPushButton#quietButton:hover { color: ${text}; text-decoration: underline; }
QLineEdit, QSpinBox, QTextEdit, QTableWidget, QTreeWidget, QComboBox {
    background: ${background};
    border: 1px solid ${border};
    border-radius: 2px;
    padding: 6px;
    color: ${text};
}
QLineEdit:focus, QSpinBox:focus, QTextEdit:focus {
    border-color: ${primary};
}
QComboBox:focus { border-color: ${primary}; }
QLineEdit:disabled, QComboBox:disabled, QSpinBox:disabled, QTextEdit:disabled {
    color: ${subtext}; background: ${background}; border-color: ${border};
}
QLineEdit::placeholder {
    color: ${subtext};
}
QLineEdit, QComboBox, QSpinBox { min-height: ${size_input_content}px; padding: ${size_field_padding_y}px 12px; font-size: ${font_body}px; }
QComboBox::drop-down { border: none; background: transparent; width: 24px; }
QComboBox::down-arrow { image: none; width: 0; height: 0; }
QComboBox { padding-right:36px; }
QTableWidget::item { padding: 0 ${size_cell_padding}px; }
QTableWidget, QTreeWidget {
    background: ${surface};
    font-size: ${font_table_body}px;
    gridline-color: ${border};
    selection-background-color: ${selection};
    selection-color: ${text};
    alternate-background-color: ${surface};
}
QHeaderView::section {
    background: ${surface};
    color: ${subtext};
    border: none;
    border-bottom: 1px solid ${border};
    padding: 0 ${size_cell_padding}px;
    font-size: ${font_table_header}px;
    font-weight: 700;
}
QHeaderView::section:checked { color: ${text}; }
QProgressBar {
    border: 1px solid ${border};
    border-radius: 2px;
    background: ${background};
    height: 20px;
    color: ${text};
    text-align: center;
}
QProgressBar::chunk {
    background: ${P3};
    border-radius: 2px;
}
QCheckBox, QRadioButton {
    spacing: 8px;
    color: ${text};
}
QCheckBox::indicator, QRadioButton::indicator { width: 17px; height: 17px; }
QCheckBox[productSwitch="true"]::indicator { width: 30px; height: 18px; }
QCheckBox:disabled, QRadioButton:disabled { color: ${subtext}; }
QTableWidget[cardTable="true"] { border: none; padding: 0; }
QTableWidget[cardTable="true"] QHeaderView::section { border-right: none; }
QTreeWidget[cardTable="true"] { border: none; padding: 0; }
QFrame#conclusionDivider { background: ${divider}; border: none; }
QFrame#assetOverview { background: ${surface}; border: none; border-radius: 2px; }
QFrame#flatSection { background: transparent; border: none; }
QWidget#homeSummaryBody, QWidget#loginBrand { background: transparent; }
QFrame#titleStrip { background: ${primary}; border: none; }
QTabWidget::pane { border: 1px solid ${border}; border-radius: 2px; top: -1px; }
QTabBar::tab { background: ${surface}; color: ${subtext}; padding: 8px 14px; margin-right: 3px; border-top-left-radius: 2px; border-top-right-radius: 2px; }
QTabBar::tab:selected { background: ${selection}; color: ${text}; }
QTabWidget[pageTabs="true"]::pane { border: none; }
QTabWidget[pageTabs="true"] QTabBar::tab { background: transparent; border: none; border-bottom:2px solid transparent; border-radius:0; padding:10px 24px; }
QTabWidget[pageTabs="true"] QTabBar::tab:selected { background:transparent; border-bottom:2px solid ${primary}; font-weight:700; }
QPushButton[assetTab="true"] { border:none; border-bottom:2px solid transparent; background:transparent; padding:0 20px; }
QPushButton[assetTab="true"][active="true"] { border-bottom:2px solid ${primary}; background:transparent; font-weight:700; }
QPushButton[active="true"] { background: ${selection}; border-color: ${subtext}; color: ${text}; font-weight: 700; }

QLabel[badgeType="status"] { background: transparent; border: none; padding: 3px 2px; font-size: ${font_secondary}px; }
QLabel[badgeType="risk"][riskLevel="P1"] { color: ${button_text}; border: none; background: ${P1}; }
QLabel[badgeType="risk"][riskLevel="P2"] { color: ${button_text}; border: none; background: ${P2}; }
QLabel[badgeType="risk"][riskLevel="P3"] { color: ${button_text}; border: none; background: ${P3}; }
QLabel[badgeType="risk"][riskLevel="P4"] { color: ${button_text}; border: none; background: ${P4}; }
QLabel#metricValue[zero="true"], QLabel#smallMetricValue[zero="true"], QLabel[zero="true"], QLabel[badgeType="status"][zero="true"] { color: ${subtext}; }
QLabel#metricValue[zero="true"], QLabel#smallMetricValue[zero="true"] { font-weight: 400; }
QLabel#largeNumber { font-size: ${font_number}px; font-weight: 700; }
QLabel#numberCaption { font-size: ${font_body}px; font-weight: 400; }
QLabel#riskDetailTitle { font-size: ${font_risk_title}px; font-weight: 700; }
QLabel#detailHeading { font-size: ${font_detail_heading}px; font-weight: 700; }
QLabel#capabilityCheck { color:${primary}; font-size:${font_body}px; font-weight:700; }
QLabel#detailBody { font-size: ${font_body}px; color: ${text}; }
QLabel#contextObject { font-size: ${font_context_value}px; }
QPushButton:focus { border: 1px solid ${primary}; }
QPushButton#primaryButton:focus, QPushButton#loginPrimaryButton:focus { border-color: ${primary}; }
QPushButton#primaryButton:hover:focus, QPushButton#loginPrimaryButton:hover:focus { border-color: ${primary_hover}; }
QPushButton#primaryButton:disabled, QPushButton#loginPrimaryButton:disabled { background: ${surface}; border: 1px solid ${border}; color: ${subtext}; }
QPushButton#quietButton:disabled { color: ${subtext}; }
QListWidget#moduleNav[navigation="true"] { background: ${surface}; }
QListWidget#moduleNav[navigation="true"]::item { min-height: 26px; padding: 4px 10px; }
QListWidget#moduleNav[navigation="true"]::item:disabled { min-height: 0; padding: 0; color: ${subtext}; }
QLineEdit, QComboBox { background: ${surface}; }
QFrame#contextBar { border-bottom: 1px solid ${border}; }
QWidget#cardColumn { background: ${background}; }
QListWidget#settingsCategories { background: ${background}; border: 0; outline: 0; }
QListWidget#issueList { background: ${surface}; border: 1px solid ${border}; }
QListWidget#issueList::item { border-bottom: 1px solid ${border}; }
QListWidget#issueList::item:selected { background: ${selection}; }
QWidget#issueRow { background: transparent; }
QWidget#badgeCell { background: transparent; }
QLabel#categoryTag[severity="P2"] { color: ${P2}; border: 1px solid ${P2}; }
QWidget#numberSummary, QWidget#inlineNumberGroup { background: transparent; }
QComboBox QAbstractItemView { background: ${surface}; color: ${text}; border: 1px solid ${border}; selection-background-color: ${selection}; selection-color: ${text}; }
QToolTip { background: ${surface}; color: ${text}; border: 1px solid ${border}; padding: 4px; }

""")


_V5_STYLE = Template("""QFrame#sectionCard, QFrame#kpiGrid, QFrame#kpiCell { border-radius: 10px; }
QFrame#titleStrip { background: transparent; border: 0; max-width: 0; }
QPushButton#v5HealthSummary { padding: 1px 8px; min-height: 19px; }
QLabel#homeEnvironmentTitle { border: 0; padding: 0; font-size: 21px; }
QLabel#pageTitle { font-size: 21px; }
QPushButton, QLineEdit, QComboBox, QSpinBox, QTimeEdit, QTextEdit { border-radius: 7px; }
QPushButton#outlineButton { background: ${surface}; }
QPushButton#quietButton { border: 0; text-decoration: none; background: transparent; }
QPushButton#quietButton:hover { color: ${selected_text}; }
QLabel[pill], QPushButton[pill], QLabel[badgeType="risk"], QLabel#categoryTag, QLabel[badgeType="status"] {
  color: ${neutral}; background: ${neutral_bg}; border: 1px solid ${neutral_border};
  border-radius: 9px; padding: 1px 8px; font-size: 11px; font-weight: 700;
}
QPushButton[pill]:checked { color: ${selected_text}; border-color: ${selected_bar}; background: ${selection}; }
QHeaderView::section { background: ${sunk}; color: ${weak}; font-size: 12px; border-right: 0; }
QTabBar#textTabs { border: 1px solid ${border}; border-radius: 7px; background: ${sunk}; }
QTabBar#textTabs::tab { border: 1px solid transparent; border-radius: 6px; padding: 5px 11px; margin: 2px; }
QTabBar#textTabs::tab:selected { color: ${selected_text}; background: ${surface}; border: 1px solid ${border}; }
QFrame#sidebar, QListWidget#moduleNav[navigation="true"] { background: ${sidebar}; }
QFrame#environmentCard { border: 1px solid ${env_border}; border-radius: 9px; background: ${env}; }
QPushButton#environmentPicker { border: 0; background: transparent; text-align: left; padding: 3px 6px; font-weight: 700; }
QFrame#sidebarFooter { background: transparent; border: 0; }
QPushButton#sidebarTheme {
  background: transparent; border: 0; border-radius: 7px; padding: 0 12px;
  text-align: left; color: ${text}; font-size: 13px;
}
QPushButton#sidebarTheme:hover { background: ${hover}; }
QPushButton#sidebarTheme:focus { border: 1px solid ${selected_bar}; }
QLabel#sidebarEnvironmentMeta { font-size: 11px; }
QPushButton#sidebarRunLink { padding: 1px 4px; border: 0; background: transparent; font-size: 12px; }
QPushButton#sidebarRunLink:hover { color: ${selected_text}; }
QLabel#hostConcern { border-radius: 10px; padding: 1px 7px; min-height: 16px; }
QLabel#brandMeta { font-size: 11px; color: ${weak}; }
QLabel#brandMark { background: ${primary}; border-radius: 9px; }
QLabel#typeIcon { background: ${primary_soft}; border-radius: 7px; }
QFrame#typeCard { border-radius: 10px; border: 1px solid ${border}; background: ${surface}; }
QFrame#typeCard[selected="true"] { border: 1px solid ${selected_bar}; background: ${selection}; }
QFrame#subtleCard { border: 1px solid ${border}; border-radius: 8px; background: ${sunk}; }
QProgressBar { border: none; border-radius: 4px; background: ${track}; text-align: center; }
QProgressBar::chunk { border-radius: 4px; background: ${primary}; }
QLabel[pill="P1"], QPushButton[pill="P1"], QLabel[badgeType="risk"][riskLevel="P1"], QLabel#categoryTag[severity="P1"], QLabel[badgeType="status"][status="failed"], QLabel[badgeType="status"][status="danger"] { color: ${P1}; background: ${P1_bg}; border: 1px solid ${P1_border}; border-radius: 10px; }
QLabel[pill="P2"], QPushButton[pill="P2"], QLabel[badgeType="risk"][riskLevel="P2"], QLabel#categoryTag[severity="P2"], QLabel[badgeType="status"][status="warning"], QLabel[badgeType="status"][status="planned"] { color: ${P2}; background: ${P2_bg}; border: 1px solid ${P2_border}; border-radius: 10px; }
QLabel[pill="P3"], QPushButton[pill="P3"], QLabel[badgeType="risk"][riskLevel="P3"], QLabel#categoryTag[severity="P3"], QLabel[badgeType="status"][status="info"], QLabel[badgeType="status"][status="running"] { color: ${P3}; background: ${P3_bg}; border: 1px solid ${P3_border}; border-radius: 10px; }
QLabel[pill="P4"], QPushButton[pill="P4"], QLabel[badgeType="risk"][riskLevel="P4"], QLabel#categoryTag[severity="P4"] { color: ${neutral}; background: ${neutral_bg}; border: 1px solid ${neutral_border}; border-radius: 10px; }
QLabel[pill="success"], QPushButton[pill="success"], QLabel[badgeType="status"][status="success"], QLabel[badgeType="status"][status="available"], QLabel[badgeType="status"][status="enabled"] { color: ${success}; background: ${success_bg}; border: 1px solid ${success_border}; border-radius: 10px; }
QLabel[pill="neutral"], QPushButton[pill="neutral"], QLabel[badgeType="status"][status="unknown"], QLabel[badgeType="status"][status="offline"], QLabel[badgeType="status"][status="cancelled"] { color: ${neutral}; background: ${neutral_bg}; border: 1px solid ${neutral_border}; border-radius: 10px; }
QLabel[pill="note"], QPushButton[pill="note"] { color: ${note}; background: ${note_bg}; border: 1px solid ${note_border}; border-radius: 10px; }
QLabel[badgeType="status"][zero="true"] {
  color: ${subtext}; background: ${neutral_bg}; border-color: ${neutral_border};
}
QLabel#connectionResult { min-height: 20px; border-radius: 11px; }
QLabel#compatibilitySource { min-height: 20px; border-radius: 10px; padding: 1px 6px; }
QPushButton#outlineButton[recentOpen="true"] { padding: 0 7px; }
QPushButton#outlineButton[reportAction="true"] { padding: 0 10px; }
QPushButton#outlineButton[reportMenu="true"] { padding-right: 22px; }
QPushButton#outlineButton[reportMenu="true"]::menu-indicator {
    subcontrol-origin: border;
    subcontrol-position: center right;
    width: 10px;
    height: 10px;
    right: 10px;
}
QFrame#legendSquare { border-radius: 2px; }
QFrame#legendSquare[level="P1"] { background: ${P1}; }
QFrame#legendSquare[level="P2"] { background: ${P2}; }
QFrame#legendSquare[level="P3"] { background: ${P3}; }
QListWidget#practiceCategories { border: 1px solid ${border}; border-radius: 7px; }
QFrame#practiceCategoryRow { background: ${surface}; border-bottom: 1px solid ${border}; }
QFrame#practiceCategoryRow[selected="true"] { background: ${selection}; }
QLabel#riskDetailCaption { font-size: 13px; font-weight: 700; }
QPushButton#riskLevelFilter { min-height: 20px; padding: 0 9px; border-radius: 11px; }
QPushButton#riskLevelFilter[pill="P1"]:checked { border-color: ${P1}; }
QPushButton#riskLevelFilter[pill="P2"]:checked { border-color: ${P2}; }
QPushButton#riskLevelFilter[pill="P3"]:checked { border-color: ${P3}; }
QPushButton#riskLevelFilter[pill="neutral"]:checked { color: ${selected_text}; background: ${selection}; border-color: ${selected_bar}; }
""")
_V5_STYLE.template += '\nQLabel#riskImpact { background: ${sunk}; border: 1px solid ${border}; border-radius: 8px; padding: 10px; }\n'
for _tone in ("P1", "P2", "P3", "success", "neutral"):
    _V5_STYLE.template += (
        f'\nQFrame#verdictCircle[tone="{_tone}"] {{ border: 5px solid ${{{_tone}_border}}; '
        f'background: ${{{_tone}_bg}}; border-radius: 42px; }}'
    )



def current_stylesheet() -> str:
    parameters = {**COLORS, **{f"font_{key}": value for key, value in TYPOGRAPHY.items()},
                  **{f"size_{key}": value for key, value in SIZES.items()}}
    parameters.update(size_primary_button_content=SIZES["primary_button"]-2, size_secondary_button_content=SIZES["secondary_button"]-2)
    parameters.update(size_input_content=SIZES["input"]-2-2*SIZES["field_padding_y"])
    return _STYLE_TEMPLATE.substitute(parameters) + Template('\nQPushButton#outlineButton { border:1px solid ${border_strong}; }\nQLineEdit, QComboBox, QSpinBox, QTextEdit { border:1px solid ${border_strong}; }\nQLineEdit[readOnly="true"] { background:${sunk}; }\nQTableWidget[cardTable="true"] { border:none; }\nQLabel[uiRole="stat"] { font-size:22px; font-weight:700; }\nQLabel[uiRole="inline"] { font-size:20px; font-weight:700; }\nQLabel#homeEnvironmentTitle { font-size:22px; font-weight:700; border-left:3px solid ${primary}; padding-left:10px; }\nQPushButton#healthSummary { border:1px solid ${border_strong}; border-left:3px solid ${border_strong}; font-size:15px; padding:3px 12px; }\nQPushButton#healthSummary[healthRole="P1"] {border-left-color:${P1};}\nQPushButton#healthSummary[healthRole="P2"] {border-left-color:${P2};}\nQPushButton#healthSummary[healthRole="P3"] {border-left-color:${P3};}\nQPushButton#healthSummary[healthRole="success"] {border-left-color:${success};}\nQFrame#rowDivider {background:${border};border:0;}\nQFrame#thresholdDivider {background:${border_strong};border:0;}\nQLabel[uiRole="muted"] { font-size:13px; }\nQLabel[uiRole="card"] { font-size:15px; font-weight:700; }\nQLabel[uiRole="cluster"], QLabel[uiRole="detail"] { font-size:17px; font-weight:700; }\nQLabel[uiRole="number"] { font-size:26px; font-weight:700; }\nQLabel[uiRole="number"][compact="true"] { font-size:22px; }\nQLabel[foreground="subtext"] { color:${subtext}; }\nQLabel[foreground="text"] { color:${text}; }\nQLabel[foreground="success"] { color:${success}; }\nQLabel[foreground="P1"] { color:${P1}; }\nQLabel[foreground="P2"] { color:${P2}; }\nQLabel[foreground="P3"] { color:${P3}; }\nQWidget#plainSurface { background:transparent; }\nQFrame#sectionCard { border:1px solid ${border}; border-radius:2px; background:${surface}; }\nQFrame#kpiGrid { border:1px solid ${border}; background:${surface}; }\nQFrame#kpiCell { border:0; background:${surface}; }\nQFrame#kpiCell[divider="true"] { border-left:1px solid ${border}; }\nQLabel#categoryTag { font-size:12px; border:1px solid ${border_strong}; color:${text}; background:transparent; border-radius:2px; }\nQTabBar#textTabs { background:transparent; border-bottom:1px solid ${border}; }\nQTabBar#textTabs::tab { background:transparent; color:${subtext}; padding:6px 10px 7px; border:0; border-bottom:2px solid transparent; }\nQTabBar#textTabs::tab:selected { color:${text}; font-weight:700; border-bottom:2px solid ${text}; }\nQPushButton#environmentTab { background:transparent; border:0; border-bottom:2px solid transparent; color:${subtext}; padding:0 10px; }\nQPushButton#environmentTab:checked { color:${text}; font-weight:700; border-bottom:2px solid ${text}; }\nQPushButton#quietButton { color:${text}; text-decoration:underline; }\nQPushButton#quietButton:hover { text-decoration:underline; }\nQLabel[badgeType="status"] { font-size:14px; padding:0; }\nQTableWidget::item { padding:7px 12px; }\n').substitute(parameters) + _V5_STYLE.substitute(parameters)


def apply_application_theme(app, name: str) -> None:
    """Apply the shared palette/QSS once and refresh the currently visible windows."""
    from PySide6.QtCore import Qt
    from vstacklens.desktop.refresh_priority import prioritize_gui_theme
    from vstacklens.desktop.widgets import ensure_common_control_style

    ensure_common_control_style(app)
    requested = name if name in THEMES else "light"
    theme_filter = getattr(app, "_vstacklens_theme_filter", None)
    if requested == current_theme() and theme_filter is not None and app.styleSheet() == current_stylesheet():
        return

    windows = [window for window in app.topLevelWidgets() if window.isVisible()]
    enabled_windows = [window for window in windows if window.updatesEnabled()]
    if theme_filter is None:
        theme_filter = _window_theme_filter(app)
        app._vstacklens_theme_filter = theme_filter
    else:
        # The filter only handles Show. Palette and QSS changes otherwise
        # dispatch thousands of unrelated native events through Python.
        app.removeEventFilter(theme_filter)
    for window in enabled_windows:
        window.setUpdatesEnabled(False)
    if windows:
        app.setOverrideCursor(Qt.WaitCursor)
    try:
        with prioritize_gui_theme():
            _apply_theme_palette(app, requested)
            for window in app.topLevelWidgets():
                if window.isVisible():
                    _refresh_window_theme(window)
    finally:
        app.installEventFilter(theme_filter)
        for window in enabled_windows:
            # Qt schedules the necessary repaint when updates are re-enabled.
            window.setUpdatesEnabled(True)
        if windows:
            app.restoreOverrideCursor()


def _window_theme_filter(app):
    from PySide6.QtCore import QObject, QEvent
    from PySide6.QtWidgets import QWidget

    class WindowThemeFilter(QObject):
        def eventFilter(self, watched, event):
            if event.type() == QEvent.Show and isinstance(watched, QWidget) and watched.isWindow():
                _refresh_window_theme(watched)
            return False

    return WindowThemeFilter(app)


def _refresh_window_theme(window):
    from vstacklens.desktop.windowing import enable_windows_dark_title_bar

    theme = current_theme()
    enable_windows_dark_title_bar(window, enabled=theme == "dark")
    refresh = getattr(window, "_refresh_theme_icons", None)
    if callable(refresh) and getattr(window, "_vstacklens_icons_theme", None) != theme:
        refresh()
        window._vstacklens_icons_theme = theme


def _apply_theme_palette(app, name):
    from PySide6.QtGui import QColor, QPalette

    stylesheet = set_theme(name)
    palette = QPalette()
    for role, key in (
        (QPalette.Window, "background"), (QPalette.WindowText, "text"),
        (QPalette.Base, "background"), (QPalette.AlternateBase, "surface"),
        (QPalette.Text, "text"), (QPalette.Button, "surface"),
        (QPalette.ButtonText, "text"), (QPalette.Highlight, "selection"),
        (QPalette.HighlightedText, "text"), (QPalette.ToolTipBase, "surface"),
        (QPalette.ToolTipText, "text"), (QPalette.PlaceholderText, "subtext"),
    ):
        palette.setColor(role, QColor(COLORS[key]))
    for role in (QPalette.WindowText, QPalette.Text, QPalette.ButtonText):
        palette.setColor(QPalette.Disabled, role, QColor(COLORS["subtext"]))
    if app.palette() != palette:
        app.setPalette(palette)
    if app.styleSheet() != stylesheet:
        app.setStyleSheet(stylesheet)


APP_STYLE = ""
set_theme("light")

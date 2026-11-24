"""
GUI module - PyQt5 based graphical interface similar to Bitcoin Core
"""

from .main_window import MainWindow
from .console_widget import ConsoleWidget
from .peers_widget import PeersWidget
from .settings_dialog import SettingsDialog

__all__ = [
    'MainWindow',
    'ConsoleWidget',
    'PeersWidget', 
    'SettingsDialog'
]
"""Extensible Plugin System for PhishShield (Detectors & SOAR Actions)."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Dict


class ThreatPlugin(ABC):
    id: str = "base_plugin"
    name: str = "Base Plugin"
    version: str = "1.0.0"
    kind: str = "detector"  # detector | soar
    description: str = ""
    enabled: bool = True

    def info(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "version": self.version,
            "kind": self.kind,
            "description": self.description,
            "enabled": self.enabled,
        }

    @abstractmethod
    def execute(self, context: Dict[str, Any]) -> Dict[str, Any]:
        """Run the plugin against a message, URL, or incident context."""
        raise NotImplementedError

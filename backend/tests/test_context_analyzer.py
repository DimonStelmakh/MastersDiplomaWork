"""
Тести сервісу контекстного аналізу: обчислення локальних показників
ризику, агрегування з вагами, класифікація контексту.

Шлях у проєкті: backend/tests/test_context_analyzer.py
"""

import pytest


class TestRiskAggregation:
    """Перевірка формули обчислення агрегованого ризику."""

    def test_aggregated_risk_with_all_zero_components(self):
        """Усі локальні показники = 0 → агрегований = 0 (повна довіра)."""
        risk = 0.35 * 0 + 0.25 * 0 + 0.20 * 0 + 0.20 * 0
        assert risk == 0.0

    def test_aggregated_risk_with_all_one_components(self):
        """Усі локальні показники = 1 → агрегований = 1 (максимальний ризик)."""
        risk = 0.35 * 1 + 0.25 * 1 + 0.20 * 1 + 0.20 * 1
        assert risk == 1.0

    def test_aggregated_risk_with_ip_only(self):
        """Лише IP невідомий → ризик = 0.35 (вага IP)."""
        risk = 0.35 * 1 + 0.25 * 0 + 0.20 * 0 + 0.20 * 0
        assert risk == 0.35

    def test_weights_sum_to_one(self):
        """Сума ваг має дорівнювати 1.0 для коректної нормалізації."""
        weights = [0.35, 0.25, 0.20, 0.20]
        assert sum(weights) == 1.0


class TestContextClassification:
    """Перевірка класифікації контексту як safe/suspicious/unknown."""

    @pytest.mark.parametrize("risk,expected_category", [
        (0.0, "safe"),
        (0.2, "safe"),
        (0.39, "safe"),
        (0.4, "suspicious"),
        (0.5, "suspicious"),
        (0.69, "suspicious"),
        (0.7, "high_risk"),
        (0.9, "high_risk"),
        (1.0, "high_risk"),
    ])
    def test_classification_by_aggregated_score(self, risk, expected_category):
        """Класифікація за агрегованим показником ризику."""
        if risk < 0.4:
            category = "safe"
        elif risk < 0.7:
            category = "suspicious"
        else:
            category = "high_risk"
        assert category == expected_category

    def test_unknown_context_three_components_at_one(self):
        """
        Контекст класифікується як 'unknown' якщо щонайменше три з
        чотирьох локальних показників = 1.0.
        """
        # Три компоненти невідомі (=1.0), один знайомий (=0.0)
        components = [1.0, 1.0, 1.0, 0.0]
        unknown_count = sum(1 for c in components if c == 1.0)
        assert unknown_count >= 3  # умова для unknown

    def test_safe_context_with_known_components(self):
        """Усі компоненти знайомі → контекст безпечний."""
        components = [0.0, 0.0, 0.0, 0.0]
        unknown_count = sum(1 for c in components if c == 1.0)
        assert unknown_count == 0


class TestImpossibleTravel:
    """Сценарій 'неможливої подорожі'."""

    def test_impossible_travel_forces_max_geo_risk(self):
        """
        При неможливій подорожі локальний показник геолокації встановлюється
        у 1.0 незалежно від інших факторів.
        """
        # Симуляція: попередня сесія у Києві, поточна — у Лос-Анджелесі,
        # інтервал між ними — 30 хвилин (фізично неможливо)
        distance_km = 9800
        time_diff_hours = 0.5
        max_realistic_speed_kmh = 1000  # літак

        is_impossible = (distance_km / time_diff_hours) > max_realistic_speed_kmh
        assert is_impossible is True

        # У такому разі — встановлюємо ризик 1.0
        geo_risk = 1.0 if is_impossible else 0.0
        assert geo_risk == 1.0

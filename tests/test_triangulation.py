import math

import pytest

from app.triangulation import distance_to_rssi, rssi_to_distance, trilaterate

SENSORS = [(0.0, 0.0), (10.0, 0.0), (5.0, 8.0)]


def exact_anchors(point, sensors=SENSORS):
    return [(x, y, math.dist((x, y), point)) for x, y in sensors]


def test_rssi_to_distance_known_values():
    assert rssi_to_distance(-40) == pytest.approx(1.0)    # RSSI на 1 метре
    assert rssi_to_distance(-70) == pytest.approx(10.0)   # при n = 3: 30 dB = 10 м


def test_distance_and_rssi_are_inverse():
    for d in (0.7, 3.0, 12.5):
        assert rssi_to_distance(distance_to_rssi(d)) == pytest.approx(d)


@pytest.mark.parametrize("point", [(8.0, 6.0), (1.0, 1.0), (5.0, 3.0), (12.0, 9.0)])
def test_exact_distances_give_exact_point(point):
    x, y = trilaterate(exact_anchors(point))
    assert x == pytest.approx(point[0], abs=1e-6)
    assert y == pytest.approx(point[1], abs=1e-6)


def test_four_sensors():
    sensors = SENSORS + [(0.0, 8.0)]
    x, y = trilaterate(exact_anchors((4.0, 5.0), sensors))
    assert (x, y) == pytest.approx((4.0, 5.0), abs=1e-6)


def test_small_errors_give_small_position_error():
    anchors = [(x, y, d + err) for (x, y, d), err in zip(exact_anchors((8.0, 6.0)), (0.3, -0.3, 0.3))]
    x, y = trilaterate(anchors)
    assert math.dist((x, y), (8.0, 6.0)) < 2.0


def test_less_than_three_sensors_returns_none():
    assert trilaterate(exact_anchors((8.0, 6.0))[:2]) is None
    assert trilaterate([]) is None


def test_collinear_sensors_return_none():
    line = [(0.0, 0.0), (5.0, 0.0), (10.0, 0.0)]
    assert trilaterate(exact_anchors((4.0, 3.0), line)) is None
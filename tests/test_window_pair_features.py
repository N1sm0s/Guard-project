import numpy as np

from integrityguard.window_pair_features import bag_features


def test_singleton_bag_has_size_one_and_mean_equals_max_equals_row():
    x = np.array([[1.0, 2.0, 3.0]])
    out = bag_features(x, bag_ids=["a"], responder_ports=[53])
    assert out.shape == (1, 2 + 2 * 3)
    assert out[0, 0] == 1  # bag_size
    assert out[0, 1] == 1  # distinct responder ports
    assert np.allclose(out[0, 2:5], [1.0, 2.0, 3.0])  # mean
    assert np.allclose(out[0, 5:8], [1.0, 2.0, 3.0])  # max


def test_two_flows_in_same_bag_share_size_and_mean_max():
    x = np.array([[1.0, 4.0], [3.0, 2.0]])
    out = bag_features(x, bag_ids=["w1", "w1"], responder_ports=[5300, 5400])
    assert out[0, 0] == 2 and out[1, 0] == 2
    assert out[0, 1] == 2 and out[1, 1] == 2  # two distinct ports
    assert np.allclose(out[0, 2:4], [2.0, 3.0])  # mean of (1,4) and (3,2)
    assert np.allclose(out[0, 4:6], [3.0, 4.0])  # max: elementwise max of (1,4) and (3,2)
    assert np.allclose(out[1, 4:6], [3.0, 4.0])  # same bag, same max for the other flow


def test_bags_do_not_mix():
    x = np.array([[10.0], [20.0], [30.0]])
    out = bag_features(x, bag_ids=["a", "b", "a"], responder_ports=[1, 1, 2])
    assert out[0, 0] == 2 and out[1, 0] == 1 and out[2, 0] == 2
    assert out[1, 1] == 1  # bag b has one port
    assert out[0, 1] == 2 and out[2, 1] == 2  # bag a has ports 1 and 2
    assert np.isclose(out[1, 2], 20.0)  # bag b mean is its own row only
    assert np.isclose(out[0, 2], 20.0)  # bag a mean of 10 and 30


def test_output_is_finite_and_same_length():
    rng = np.random.default_rng(1907)
    x = rng.random((50, 33))
    bags = [f"w{i % 5}" for i in range(50)]
    ports = [int(p) for p in rng.integers(1, 1000, 50)]
    out = bag_features(x, bag_ids=bags, responder_ports=ports)
    assert out.shape == (50, 2 + 2 * 33)
    assert np.isfinite(out).all()

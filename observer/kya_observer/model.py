"""Isolation forest per agent image, calibrated on benign runs only."""
from __future__ import annotations

import numpy as np
from sklearn.ensemble import IsolationForest

from .events import Event
from .features import FeatureWindow, ImageProfile


class ImageModel:
    """Maps a feature vector to an anomaly score a_t in [0, 1].

    A raw isolation-forest score does not use the full [0, 1] range, so it is rescaled:
    the median benign vector maps to 0 and the 99.5th percentile of benign runs that the
    forest was not fitted on maps to 0.5.
    """

    def __init__(self, seed: int = 0):
        self.profile = ImageProfile()
        self.forest = IsolationForest(n_estimators=100, random_state=seed)
        self.low = 0.0
        self.high = 1.0

    def fit(self, runs: list[list[Event]]) -> "ImageModel":
        for run in runs:
            self.profile.learn(run)
        cut = max(1, int(len(runs) * 0.75))
        fit_x = np.vstack([vectors(r, self.profile) for r in runs[:cut]])
        held_x = np.vstack([vectors(r, self.profile) for r in runs[cut:] or runs])
        self.forest.fit(fit_x)
        raw = -self.forest.score_samples(held_x)
        self.low, self.high = np.quantile(raw, [0.5, 0.995])
        return self

    def score(self, x: np.ndarray) -> np.ndarray:
        raw = -self.forest.score_samples(np.atleast_2d(x))
        return np.clip((raw - self.low) / (2 * max(self.high - self.low, 1e-6)), 0.0, 1.0)


def vectors(run: list[Event], profile: ImageProfile) -> np.ndarray:
    window = FeatureWindow(profile)
    return np.array([window.update(e) for e in run])

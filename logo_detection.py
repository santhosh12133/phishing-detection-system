"""Image preprocessing and inference for the project's saved logo classifier."""

from functools import lru_cache
from pathlib import Path
from typing import BinaryIO, Dict
import os

import numpy as np
from PIL import Image, UnidentifiedImageError


class LogoAnalysisError(ValueError):
    """Raised when an image cannot be scored by the saved model."""


# A logo never needs more than this; larger images are refused before any pixels are decoded.
_MAX_IMAGE_PIXELS = 20_000_000


def _keras_module():
    """Keras 2 API: tf_keras (TensorFlow 2.16+) or tf.keras (TensorFlow 2.13-2.15).

    model.h5 is a Keras 2 file, which tf_keras loads reliably on newer TensorFlow versions.
    """
    try:
        import tf_keras

        return tf_keras
    except ImportError:
        pass
    try:
        import tensorflow as tf
    except ImportError as error:
        raise LogoAnalysisError(
            'The logo check needs TensorFlow, which is not installed. '
            'Install it with: pip install -r requirements-logo.txt'
        ) from error
    return tf.keras


@lru_cache(maxsize=1)
def logo_tool_installed() -> bool:
    """Cheap check for the menu: is TensorFlow present at all? Never imports it (that costs ~300 MB)."""
    import importlib.util

    return any(importlib.util.find_spec(name) is not None for name in ("tf_keras", "tensorflow"))


def logo_model_available() -> bool:
    """True when TensorFlow is importable; the model itself loads on first use."""
    try:
        _keras_module()
        return True
    except LogoAnalysisError:
        return False


@lru_cache(maxsize=1)
def _load_model():
    model_path = Path(__file__).with_name('model.h5')
    if not model_path.is_file():
        raise LogoAnalysisError('The logo model file model.h5 is missing.')

    keras = _keras_module()
    try:
        model = keras.models.load_model(str(model_path), compile=False)
    except Exception as error:
        raise LogoAnalysisError('Could not load model.h5 with the installed TensorFlow version.') from error

    if model.input_shape[1:] != (65, 65, 3) or model.output_shape[-1] != 2:
        raise LogoAnalysisError('model.h5 does not have the expected 65x65 RGB, two-class interface.')
    return model


def analyze_logo(image_file: BinaryIO) -> Dict[str, object]:
    """Classify an uploaded image using model.h5 and return its fake-class score."""
    try:
        with Image.open(image_file) as uploaded_image:
            width, height = uploaded_image.size
            if width * height > _MAX_IMAGE_PIXELS:
                raise LogoAnalysisError('The image dimensions are too large. Upload a logo under 20 megapixels.')
            if getattr(uploaded_image, 'n_frames', 1) > 1:
                uploaded_image.seek(0)
            image = uploaded_image.convert('RGB').resize((65, 65), Image.Resampling.BILINEAR)
    except LogoAnalysisError:
        raise
    except Image.DecompressionBombError as error:
        raise LogoAnalysisError('The image dimensions are too large. Upload a logo under 20 megapixels.') from error
    except (UnidentifiedImageError, OSError, ValueError, SyntaxError) as error:
        raise LogoAnalysisError('The uploaded file is not a readable image.') from error

    image_array = np.asarray(image, dtype=np.float32)[np.newaxis, ...] / 255.0
    try:
        probabilities = np.asarray(_load_model()(image_array, training=False)).reshape(-1)
    except LogoAnalysisError:
        raise
    except Exception as error:
        raise LogoAnalysisError('The logo model could not analyze this image.') from error

    if probabilities.size != 2 or not np.isfinite(probabilities).all():
        raise LogoAnalysisError('The logo model returned an invalid prediction.')

    try:
        fake_class_index = int(os.environ.get('LOGO_FAKE_CLASS_INDEX', '0'))
    except ValueError as error:
        raise LogoAnalysisError('LOGO_FAKE_CLASS_INDEX must be 0 or 1.') from error
    if fake_class_index not in (0, 1):
        raise LogoAnalysisError('LOGO_FAKE_CLASS_INDEX must be 0 or 1.')

    fake_probability = float(probabilities[fake_class_index])
    return {
        'label': 'Potentially fake or impersonated logo' if fake_probability >= 0.5 else 'No fake-logo signal detected',
        'fake_probability': fake_probability,
        'confidence': max(fake_probability, 1 - fake_probability),
        'class_index': fake_class_index if fake_probability >= 0.5 else 1 - fake_class_index,
    }
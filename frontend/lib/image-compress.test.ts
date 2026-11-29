import assert from 'node:assert/strict';
import test from 'node:test';
import {
	MAX_CLIENT_IMAGE_BYTES,
	MAX_CLIENT_IMAGE_DIM,
	compressImageIfNeeded,
	isImageFilenameOrMime,
	scaledDimensions,
	shouldCompressImage,
} from './image-compress.ts';

test('isImageFilenameOrMime matches image MIME types and image filename extensions', () => {
	assert.equal(isImageFilenameOrMime('photo.bin', 'image/png'), true);
	assert.equal(isImageFilenameOrMime('qr.jpeg', ''), true);
	assert.equal(isImageFilenameOrMime('IMG_1234.HEIC', ''), true);
	assert.equal(isImageFilenameOrMime('clip.heif', 'application/octet-stream'), true);
	assert.equal(isImageFilenameOrMime('anim.webp', ''), true);
	assert.equal(isImageFilenameOrMime('shot.BMP', ''), true);
	assert.equal(isImageFilenameOrMime('call.mp3', 'audio/mpeg'), false);
	assert.equal(isImageFilenameOrMime('mail.eml', 'message/rfc822'), false);
	assert.equal(isImageFilenameOrMime('notes.txt', ''), false);
});

test('shouldCompressImage triggers only when dimensions exceed MAX_CLIENT_IMAGE_DIM or bytes exceed MAX_CLIENT_IMAGE_BYTES', () => {
	assert.equal(shouldCompressImage(MAX_CLIENT_IMAGE_DIM, 900, MAX_CLIENT_IMAGE_BYTES), false);
	assert.equal(shouldCompressImage(800, 800, 250_000), false);
	assert.equal(shouldCompressImage(MAX_CLIENT_IMAGE_DIM + 1, 900, 100_000), true);
	assert.equal(shouldCompressImage(900, MAX_CLIENT_IMAGE_DIM + 1, 100_000), true);
	assert.equal(shouldCompressImage(1080, 1920, 400_000), true);
	assert.equal(shouldCompressImage(800, 600, MAX_CLIENT_IMAGE_BYTES + 1), true);
});

test('scaledDimensions preserves proportions above maxDim and returns originals when within bounds', () => {
	assert.deepEqual(scaledDimensions(1200, 800), { width: 1200, height: 800 });
	assert.deepEqual(scaledDimensions(1600, 1200), { width: 1600, height: 1200 });
	assert.deepEqual(scaledDimensions(3200, 1600), { width: 1600, height: 800 });
	assert.deepEqual(scaledDimensions(1200, 2400), { width: 800, height: 1600 });
	assert.deepEqual(scaledDimensions(3000, 2000, 1500), { width: 1500, height: 1000 });
});

test('compressImageIfNeeded returns non-images and GIFs untouched', async () => {
	const textFile = new File(['hello'], 'chat.txt', { type: 'text/plain' });
	const gifByMime = new File(['GIF89a'], 'anim.bin', { type: 'image/gif' });
	const gifByExt = new File(['GIF89a'], 'anim.GIF', { type: '' });

	assert.equal(await compressImageIfNeeded(textFile), textFile);
	assert.equal(await compressImageIfNeeded(gifByMime), gifByMime);
	assert.equal(await compressImageIfNeeded(gifByExt), gifByExt);
});

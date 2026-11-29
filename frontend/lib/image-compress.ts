export const MAX_CLIENT_IMAGE_DIM = 1600;
export const MAX_CLIENT_IMAGE_BYTES = 1_200_000;

const IMAGE_EXT_RE = /\.(png|jpe?g|webp|gif|bmp|heic|heif)$/i;
const GIF_EXT_RE = /\.gif$/i;

/** Return true if a file looks like an image by MIME type or filename extension. */
export function isImageFilenameOrMime(name: string, type: string): boolean {
	return type.startsWith('image/') || IMAGE_EXT_RE.test(name);
}

/** Return true if an image exceeds client dimension or byte thresholds for compression. */
export function shouldCompressImage(width: number, height: number, bytes: number): boolean {
	return Math.max(width, height) > MAX_CLIENT_IMAGE_DIM || bytes > MAX_CLIENT_IMAGE_BYTES;
}

/** Scale dimensions proportionally to fit within maxDim while preserving originals when smaller. */
export function scaledDimensions(width: number, height: number, maxDim = MAX_CLIENT_IMAGE_DIM): { width: number; height: number } {
	if (width <= 0 || height <= 0 || Math.max(width, height) <= maxDim) {
		return { width, height };
	}
	const scale = maxDim / Math.max(width, height);
	return {
		width: Math.max(1, Math.round(width * scale)),
		height: Math.max(1, Math.round(height * scale)),
	};
}

function loadHtmlImage(file: File): Promise<HTMLImageElement> {
	return new Promise((resolve, reject) => {
		const url = URL.createObjectURL(file);
		const img = new Image();
		img.onload = () => {
			URL.revokeObjectURL(url);
			resolve(img);
		};
		img.onerror = () => {
			URL.revokeObjectURL(url);
			reject(new Error('Failed to decode image'));
		};
		img.src = url;
	});
}

async function renderCompressedJpeg(source: CanvasImageSource, width: number, height: number, file: File): Promise<File> {
	const target = scaledDimensions(width, height);
	const canvas = document.createElement('canvas');
	canvas.width = target.width;
	canvas.height = target.height;
	const ctx = canvas.getContext('2d');
	if (!ctx) return file;

	ctx.fillStyle = '#ffffff';
	ctx.fillRect(0, 0, target.width, target.height);
	ctx.drawImage(source, 0, 0, target.width, target.height);

	const blob = await new Promise<Blob | null>((resolve) => canvas.toBlob(resolve, 'image/jpeg', 0.92));
	if (!blob) return file;

	const dimsShrank = target.width < width || target.height < height;
	if (blob.size >= file.size && !dimsShrank) return file;

	const nextName = /\.[^.]+$/.test(file.name) ? file.name.replace(/\.[^.]+$/, '.jpg') : `${file.name || 'image'}.jpg`;
	return new File([blob], nextName, { type: 'image/jpeg', lastModified: file.lastModified });
}

/** Compress oversized non-GIF images on the client while leaving small crisp images untouched. */
export async function compressImageIfNeeded(file: File): Promise<File> {
	if (!isImageFilenameOrMime(file.name, file.type)) return file;
	if (file.type === 'image/gif' || GIF_EXT_RE.test(file.name)) return file;
	if (typeof document === 'undefined') return file;

	try {
		if (typeof createImageBitmap === 'function') {
			const bitmap = await createImageBitmap(file);
			try {
				if (!bitmap.width || !bitmap.height || !shouldCompressImage(bitmap.width, bitmap.height, file.size)) {
					return file;
				}
				return await renderCompressedJpeg(bitmap, bitmap.width, bitmap.height, file);
			} finally {
				bitmap.close();
			}
		}

		const img = await loadHtmlImage(file);
		if (!img.naturalWidth || !img.naturalHeight || !shouldCompressImage(img.naturalWidth, img.naturalHeight, file.size)) {
			return file;
		}
		return await renderCompressedJpeg(img, img.naturalWidth, img.naturalHeight, file);
	} catch {
		return file;
	}
}

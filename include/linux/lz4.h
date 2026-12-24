#ifndef __LZ4_H__
#define __LZ4_H__
/*
 * Kernel interface for LZ4 (v1.10.0).
 */
#include "../../lib/lz4/lz4.h"
#include "../../lib/lz4/lz4hc.h"

#define LZ4_MEM_COMPRESS	LZ4_STREAM_MINSIZE
#define LZ4HC_MEM_COMPRESS	LZ4_STREAMHC_MINSIZE

static inline size_t lz4_compressbound(size_t isize)
{
	return LZ4_COMPRESSBOUND(isize);
}

static inline int lz4_compress(const unsigned char *src, size_t src_len,
		unsigned char *dst, size_t *dst_len, void *wrkmem)
{
	int ret = LZ4_compress_fast_extState(wrkmem, (const char *)src,
					     (char *)dst, src_len, *dst_len, 1);

	if (!ret)
		return -EINVAL;
	*dst_len = ret;
	return 0;
}

static inline int lz4hc_compress(const unsigned char *src, size_t src_len,
		unsigned char *dst, size_t *dst_len, void *wrkmem)
{
	int ret = LZ4_compress_HC_extStateHC(wrkmem, (const char *)src,
					     (char *)dst, src_len, *dst_len,
					     LZ4HC_CLEVEL_DEFAULT);

	if (!ret)
		return -EINVAL;
	*dst_len = ret;
	return 0;
}

static inline int lz4_decompress(const unsigned char *src, size_t *src_len,
		unsigned char *dest, size_t actual_dest_len)
{
	int ret = LZ4_decompress_safe((const char *)src, (char *)dest,
				      *src_len, actual_dest_len);

	return ret < 0 ? ret : 0;
}

static inline int lz4_decompress_unknownoutputsize(const unsigned char *src,
		size_t src_len, unsigned char *dest, size_t *dest_len)
{
	int ret = LZ4_decompress_safe((const char *)src, (char *)dest,
				      src_len, *dest_len);

	if (ret < 0)
		return ret;
	*dest_len = ret;
	return 0;
}
#endif

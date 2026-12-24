ccflags-y += -O3 -DLZ4_FREESTANDING=1 -DLZ4_FAST_DEC_LOOP=1

lz4-core-y := lz4.o lz4hc.o
ifneq ($(filter y,$(CONFIG_LZ4_COMPRESS) $(CONFIG_LZ4HC_COMPRESS) $(CONFIG_LZ4_DECOMPRESS)),)
obj-y += lz4-core.o
endif

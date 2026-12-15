/*
 * P-521 verification on two cores (p521v_dual.c): the split API of p521_verify.h, with
 * u1 G on another core while the calling core computes u2 Q.
 */
#ifndef P521V_DUAL_H
#define P521V_DUAL_H

#include <stddef.h>
#include <stdint.h>

/* Starts the other core's worker if it isn't running (untimed): 0 on success */
int p521v_dual_init(void);

/* 1 if the signature is valid, 0 if not; p521v_dual_init() must have succeeded */
int p521v_verify_dual(const uint8_t q[132], const uint8_t* digest, size_t dlen,
                      const uint8_t rs[132]);

#endif

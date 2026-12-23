/*
 * Make Samsung's SysScope see an official binary
 *
 * aboot tells Android whether boot and recovery are signed by Samsung in the
 * cordon= word of the kernel command line. The value is one AES-128-ECB block
 * in hex. Its plaintext is 16 characters, the first 8 are the status in hex:
 * ff000000 for official, ee000000 for custom. The key is made from the unique
 * number of the UFS chip, which aboot also passes as androidboot.serialno.
 *
 * With sec_cordon.official=1 the value is replaced in /proc/cmdline before init
 * starts, so that iris unlock keeps working with this kernel.
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2 as
 * published by the Free Software Foundation.
 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <crypto/aes.h>
#include <linux/crypto.h>
#include <linux/err.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/moduleparam.h>
#include <linux/string.h>

#define SERIAL_WORD	"androidboot.serialno="
#define SERIAL_BYTES	8
#define CORDON_WORD	"cordon="

static bool official;
module_param(official, bool, 0444);
MODULE_PARM_DESC(official,
	"Replace aboot's cordon= value with one that means official (default: off)");

/* Return the value of the next word that starts with the given text. */
static char * __init find_value(char *line, const char *word)
{
	char *p = line;

	while ((p = strstr(p, word))) {
		char *value = p + strlen(word);

		if (p == line || p[-1] == ' ')
			return value;
		p = value;
	}
	return NULL;
}

static void __init derive_key(u8 *k, const u8 *u)
{
	static const u8 m[] __initconst = "tb$3bb$^";

	k[0] = 0;
	k[4] = u[1] ^ m[2];
	k[5] = u[2] ^ m[1];
	k[8] = k[5] ^ u[5];
	k[9] = u[7] ^ m[3];
	k[13] = u[3] ^ u[4];
	k[14] = u[6] ^ m[5];
	k[15] = 0;
	k[1] = k[8] ^ m[0] ^ m[2];
	k[2] = k[9] ^ m[1];
	k[3] = k[4] ^ u[4];
	k[6] = k[13] ^ m[5];
	k[7] = m[3] ^ m[4];
	k[10] = k[8] ^ m[0];
	k[11] = m[4] ^ m[6];
	k[12] = k[14] ^ m[6];
}

static int __init make_official_value(char *hex, const u8 *serial)
{
	static const u8 status[] __initconst = "ff00000000000000";
	u8 key[AES_KEYSIZE_128], block[AES_BLOCK_SIZE];
	struct crypto_cipher *aes;
	int ret;

	aes = crypto_alloc_cipher("aes", 0, 0);
	if (IS_ERR(aes))
		return PTR_ERR(aes);

	derive_key(key, serial);
	ret = crypto_cipher_setkey(aes, key, sizeof(key));
	if (!ret) {
		crypto_cipher_encrypt_one(aes, block, status);
		bin2hex(hex, block, sizeof(block));
	}
	crypto_free_cipher(aes);
	return ret;
}

static int __init sec_cordon_init(void)
{
	char hex[2 * AES_BLOCK_SIZE];
	u8 serial[SERIAL_BYTES];
	char *value;
	int ret, count = 0;

	if (!official)
		return 0;

	value = find_value(saved_command_line, SERIAL_WORD);
	if (!value || strcspn(value, " ") < 2 * SERIAL_BYTES ||
	    hex2bin(serial, value, SERIAL_BYTES)) {
		pr_err("no usable serial number on the command line\n");
		return -EINVAL;
	}

	ret = make_official_value(hex, serial);
	if (ret) {
		pr_err("cannot encrypt the value: %d\n", ret);
		return ret;
	}

	for (value = saved_command_line;
	     (value = find_value(value, CORDON_WORD));) {
		if (strcspn(value, " ") != sizeof(hex))
			continue;
		memcpy(value, hex, sizeof(hex));
		count++;
	}
	pr_info("replaced %d cordon value(s)\n", count);
	return 0;
}
/* After the AES driver, before init reads /proc/cmdline. */
late_initcall(sec_cordon_init);

# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

# Copyright (C) 2006, 2007, 2009-2011 Nominum, Inc.
#
# Permission to use, copy, modify, and distribute this software and its
# documentation for any purpose with or without fee is hereby granted,
# provided that the above copyright notice and this permission notice
# appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND NOMINUM DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL NOMINUM BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT
# OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

import binascii
import unittest

import dns.exception
import dns.rdata
import dns.rdataclass
import dns.rdatatype
from dns.rdtypes.IN.WKS import WKS

import tests.ttxt_module

class RdataTestCase(unittest.TestCase):

    def test_str(self):
        rdata = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, "1.2.3.4")
        self.failUnless(rdata.address == "1.2.3.4")

    def test_unicode(self):
        rdata = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, u"1.2.3.4")
        self.failUnless(rdata.address == "1.2.3.4")

    def test_module_registration(self):
        TTXT = 64001
        dns.rdata.register_type(tests.ttxt_module, TTXT, 'TTXT')
        rdata = dns.rdata.from_text(dns.rdataclass.IN, TTXT, 'hello world')
        self.failUnless(rdata.strings == [b'hello', b'world'])
        self.failUnless(dns.rdatatype.to_text(TTXT) == 'TTXT')
        self.failUnless(dns.rdatatype.from_text('TTXT') == TTXT)

    def test_module_reregistration(self):
        def bad():
            TTXTTWO = dns.rdatatype.TXT
            dns.rdata.register_type(tests.ttxt_module, TTXTTWO, 'TTXTTWO')
        self.failUnlessRaises(dns.rdata.RdatatypeExists, bad)

    def test_wks_bounds(self):
        IN = dns.rdataclass.IN
        WKS_TYPE = dns.rdatatype.WKS
        rd = dns.rdata.from_text(IN, WKS_TYPE, "10.0.0.1 udp 0")
        self.assertEqual(rd.bitmap, b"\x80")
        rd = dns.rdata.from_text(IN, WKS_TYPE, "10.0.0.1 udp 65535")
        self.assertEqual(len(rd.bitmap), 8192)
        self.assertEqual(rd.bitmap[-1], 1)
        with self.assertRaises(dns.exception.SyntaxError):
            dns.rdata.from_text(IN, WKS_TYPE, "10.0.0.1 udp 65536")
        # a huge service number must be rejected before the bitmap is grown
        with self.assertRaises(dns.exception.SyntaxError):
            dns.rdata.from_text(IN, WKS_TYPE, "10.0.0.1 udp 16777215")
        # test direct invocation of the constructor too
        WKS(IN, WKS_TYPE, "10.0.0.1", 1, bytearray())
        WKS(IN, WKS_TYPE, "10.0.0.1", 1, bytearray(8192))
        with self.assertRaises(ValueError):
            WKS(IN, WKS_TYPE, "10.0.0.1", 1, bytearray(8193))
        # wire format: address + protocol + bitmap
        prefix = b"\x0a\x00\x00\x01\x11"
        wire = prefix + b"\x00" * 8191 + b"\x01"
        rd = dns.rdata.from_wire(IN, WKS_TYPE, wire, 0, len(wire))
        self.assertEqual(len(rd.bitmap), 8192)
        wire = prefix + b"\x00" * 8192 + b"\x01"
        with self.assertRaises(dns.exception.FormError):
            dns.rdata.from_wire(IN, WKS_TYPE, wire, 0, len(wire))
        # generic (RFC 3597) text syntax goes through the wire parser
        text = r"\# %d %s" % (len(wire), binascii.hexlify(wire).decode())
        with self.assertRaises(dns.exception.FormError):
            dns.rdata.from_text(IN, WKS_TYPE, text)

if __name__ == '__main__':
    unittest.main()

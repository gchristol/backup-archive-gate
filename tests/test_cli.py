import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
import warnings
import zipfile

ROOT = Path(__file__).resolve().parents[1]
DATA = {"a.txt": b"alpha\n", "nested/b.bin": b"\x00\x01xyz"}
SYNTHETIC_PRIVATE = "SYNTHETIC_PRIVATE_NAME"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def tar_bytes(files=DATA, fmt=tarfile.USTAR_FORMAT, special=None):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=fmt) as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        if special is not None:
            tf.addfile(special)
    return out.getvalue()


def zip_bytes(files=DATA, compression=zipfile.ZIP_DEFLATED, extra=None):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", compression=compression) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
        if extra is not None:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                zf.writestr(*extra)
    return out.getvalue()


class CliCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name)
        self.counter = 0

    def write(self, raw, suffix, files=DATA, manifest=None):
        self.counter += 1
        archive = self.folder / ("archive-" + str(self.counter) + suffix)
        archive.write_bytes(raw)
        baseline = self.folder / ("manifest-" + str(self.counter) + ".json")
        info = {"schema_version": 1, "archive_bytes": len(raw), "archive_sha256": sha(raw),
                "files": {name: {"size": len(data), "sha256": sha(data)} for name, data in files.items()}}
        baseline.write_text(json.dumps(info if manifest is None else manifest), encoding="utf-8")
        return archive, baseline

    def cli(self, *args):
        env = dict(os.environ, PYTHONPATH=str(ROOT / "src"), PYTHONDONTWRITEBYTECODE="1")
        return subprocess.run([sys.executable, "-m", "backup_archive_gate", *map(str, args)],
                              capture_output=True, env=env, cwd=self.folder, timeout=15)

    def report(self, archive, baseline, *args, exit_code=0, code=None):
        p = self.cli("check", archive, "--manifest", baseline, "--json", *args)
        self.assertEqual(p.returncode, exit_code, p.stdout + p.stderr)
        self.assertNotIn(b"Traceback", p.stdout + p.stderr)
        report = json.loads(p.stdout)
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["status"], {0:"PASS", 1:"FAIL", 2:"INCOMPLETE", 3:"INCOMPLETE"}[exit_code])
        if code is not None:
            self.assertIn(code, [issue["code"] for issue in report["issues"]])
        return report

    def checked_bytes(self, data, suffix, *args, files=DATA, exit_code=0, code=None):
        a, m = self.write(data, suffix, files)
        before = [path.read_bytes() for path in (a, m)]
        r = self.report(a, m, *args, exit_code=exit_code, code=code)
        self.assertEqual(before, [path.read_bytes() for path in (a,m)])
        return r

    def test_valid_formats_and_expected_paths(self):
        for suffix, raw in ((".tar", tar_bytes()), (".tgz",gzip.compress(tar_bytes())),
                            (".tar.gz",gzip.compress(tar_bytes())),
                            (".zip",zip_bytes()), (".zip",zip_bytes(compression=zipfile.ZIP_STORED)),
                            (".tar",tar_bytes(fmt=tarfile.GNU_FORMAT))):
            with self.subTest(suffix=suffix):
                r = self.checked_bytes(raw,suffix,"--expect","nested/b.bin")
                self.assertEqual(r["files_checked"],2)
                self.assertEqual(r["archive_sha256"],sha(raw))
                self.assertEqual(r["checks"]["manifest"],"match")

    def test_manifest_inventory_explicit_not_proof(self):
        a, m = self.write(zip_bytes(),".zip")
        p=self.cli("manifest",a)
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertIn(b"not",p.stderr.lower())
        self.assertIn(b"proof",p.stderr.lower())
        self.assertEqual(json.loads(p.stdout), json.loads(m.read_bytes()))
        self.assertNotIn("status",json.loads(p.stdout))
        self.assertEqual(sorted(x.name for x in self.folder.iterdir()),[a.name,m.name])

    def test_archive_hash_mismatch(self):
        a,m=self.write(tar_bytes(),".tar")
        raw=bytearray(a.read_bytes());raw[512]^=1;a.write_bytes(raw)
        self.report(a,m,exit_code=1,code="ARCHIVE_HASH_MISMATCH")

    def test_member_hash_mismatch_even_when_archive_matches(self):
        a,m=self.write(zip_bytes(),".zip",{"a.txt":b"omega\n","nested/b.bin":DATA["nested/b.bin"]})
        self.report(a,m,exit_code=1,code="FILE_HASH_MISMATCH")

    def test_member_size_mismatch(self):
        a,m=self.write(zip_bytes(),".zip")
        info=json.loads(m.read_bytes());info["files"]["a.txt"]["size"]+=1
        m.write_text(json.dumps(info),encoding="utf-8")
        self.report(a,m,exit_code=1,code="FILE_SIZE_MISMATCH")

    def test_missing_and_extra_manifest_files(self):
        self.checked_bytes(zip_bytes(),".zip",files={"a.txt":DATA["a.txt"]},exit_code=1,code="UNEXPECTED_FILE")
        self.checked_bytes(zip_bytes(),".zip",files={**DATA,"missing":b"x"},exit_code=1,code="MISSING_FILE")

    def test_expected_file_missing(self):
        self.checked_bytes(zip_bytes(),".zip","--expect","missing",exit_code=1,code="EXPECTED_FILE_MISSING")

    def test_manifest_duplicate_json_keys_and_bad_size(self):
        a,m=self.write(zip_bytes(),".zip")
        m.write_text('{"schema_version":1,"schema_version":1}',encoding="utf-8")
        self.report(a,m,exit_code=2,code="INVALID_MANIFEST")
        info={"schema_version":1,"archive_bytes":True,"archive_sha256":sha(a.read_bytes()),"files":{}}
        m.write_text(json.dumps(info),encoding="utf-8")
        self.report(a,m,exit_code=2,code="INVALID_MANIFEST")

    def test_path_traversal_and_portability(self):
        for name in ("../escape","/absolute","C:/evil","C:evil",r"..\escape",r"\\host\share",
                     "x/../evil","a//b","CON.txt","dir/nul","x/space. ","a:b","a/\x1b"):
            with self.subTest(name=name):
                self.checked_bytes(zip_bytes({name:b"x"}),".zip",files={},exit_code=1,code="UNSAFE_PATH")
                self.checked_bytes(tar_bytes({name:b"x"}),".tar",files={},exit_code=1,code="UNSAFE_PATH")

    def test_case_collisions_and_parent_conflicts(self):
        for files in ({"A/a":b"x","a/B":b"x"},{"x":b"x","x/y":b"y"},{"a":b"x","A":b"y"},
                      {"é/x":b"a","e\u0301/y":b"b"}):
            with self.subTest(files=files):
                # ZIP can hold all these problematic names unchanged.
                self.checked_bytes(zip_bytes(files),".zip",files={},exit_code=1,code="PATH_COLLISION")

    def test_directory_entries_and_normalized_tar_dot_prefix(self):
        ti=tarfile.TarInfo("./nested")
        ti.type=tarfile.DIRTYPE
        archive=tar_bytes({"./nested/b.bin":DATA["nested/b.bin"]},special=ti)
        r=self.checked_bytes(archive,".tar",files={"nested/b.bin":DATA["nested/b.bin"]})
        self.assertEqual(r["directories_checked"],1)

    def test_duplicate_members(self):
        self.checked_bytes(zip_bytes({"x":b"1"},extra=("x",b"2")),".zip",files={},exit_code=1,code="PATH_COLLISION")
        ti=tarfile.TarInfo("x");ti.type=tarfile.DIRTYPE
        self.checked_bytes(tar_bytes({"x":b"1"},special=ti),".tar",files={},exit_code=1,code="PATH_COLLISION")

    def test_symlink_hardlink_special_tar_refused(self):
        for kind in (tarfile.SYMTYPE,tarfile.LNKTYPE,tarfile.CHRTYPE,tarfile.BLKTYPE,tarfile.FIFOTYPE):
            with self.subTest(kind=kind):
                ti=tarfile.TarInfo("link");ti.type=kind;ti.linkname="../other"
                self.checked_bytes(tar_bytes({},special=ti),".tar",files={},exit_code=1,code="UNSAFE_MEMBER_TYPE")

    def test_zip_symlink_refused(self):
        zi=zipfile.ZipInfo("symlink")
        zi.create_system=3;zi.external_attr=(stat.S_IFLNK|0o777)<<16
        self.checked_bytes(zip_bytes({},extra=(zi,b"../other")),".zip",files={},exit_code=1,code="UNSAFE_MEMBER_TYPE")

    def test_tar_missing_marker_truncated_data_and_nonzero_tail(self):
        raw=tar_bytes({"x":b"literal"})
        for bad,code in ((raw[:1024],"TRUNCATED_ARCHIVE"),(raw[:520],"TRUNCATED_ARCHIVE"),
                         (raw[:2048]+b"nonzero"+b"\0"*505,"TRAILING_DATA"),
                         (raw[:513]+b"X"+raw[514:],"FILE_HASH_MISMATCH")):
            with self.subTest(code=code):
                self.checked_bytes(bad,".tar",files={"x":b"literal"},exit_code=1,code=code)

    def test_tar_padding_and_header_checksum(self):
        raw=bytearray(tar_bytes({"x":b"x"}));raw[513]=1
        self.checked_bytes(bytes(raw),".tar",files={"x":b"x"},exit_code=1,code="INVALID_ARCHIVE")
        raw=bytearray(tar_bytes({"x":b"x"}));raw[0]^=1
        self.checked_bytes(bytes(raw),".tar",files={"x":b"x"},exit_code=1,code="INVALID_ARCHIVE")

    def test_gzip_truncated_trailer_and_crc(self):
        raw=gzip.compress(tar_bytes(),mtime=0)
        self.checked_bytes(raw[:-3],".tar.gz",exit_code=1,code="INVALID_ARCHIVE")
        bad=bytearray(raw);bad[-8]^=1
        self.checked_bytes(bytes(bad),".tar.gz",exit_code=1,code="INVALID_ARCHIVE")

    def test_zip_truncated_eocd_and_corrupt_stored_data(self):
        raw=zip_bytes({"x":b"abc"},compression=zipfile.ZIP_STORED)
        self.checked_bytes(raw[:-3],".zip",files={"x":b"abc"},exit_code=1,code="INVALID_ARCHIVE")
        bad=bytearray(raw);bad[31]^=1
        self.checked_bytes(bytes(bad),".zip",files={"x":b"abc"},exit_code=1,code="INVALID_ARCHIVE")

    def test_zip_local_and_central_mismatch(self):
        raw=bytearray(zip_bytes({"x":b"abc"}));raw[30]=ord("y")
        self.checked_bytes(bytes(raw),".zip",files={"x":b"abc"},exit_code=1,code="INVALID_ARCHIVE")

    def test_zip_encrypted_descriptor_zip64_refuse(self):
        raw=zip_bytes({"x":b"abc"})
        central=raw.index(b"PK\x01\x02")
        for bit in (1,8):
            bad=bytearray(raw)
            struct.pack_into("<H",bad,6,bit);struct.pack_into("<H",bad,central+8,bit)
            self.checked_bytes(bytes(bad),".zip",files={"x":b"abc"},exit_code=3,code="UNSUPPORTED_ARCHIVE")
        bad=bytearray(raw);struct.pack_into("<H",bad,len(bad)-12,0xffff)
        self.checked_bytes(bytes(bad),".zip",files={"x":b"abc"},exit_code=3,code="UNSUPPORTED_ARCHIVE")

    def test_unsupported_tar_pax(self):
        ti=tarfile.TarInfo("a"*120);ti.size=1
        out=io.BytesIO()
        with tarfile.open(fileobj=out,mode="w",format=tarfile.PAX_FORMAT) as tf:
            tf.addfile(ti,io.BytesIO(b"x"))
        self.checked_bytes(out.getvalue(),".tar",files={},exit_code=3,code="UNSUPPORTED_ARCHIVE")

    def test_resource_limits_and_compression_ratio(self):
        self.checked_bytes(zip_bytes(),".zip","--max-entries","1",exit_code=3,code="LIMIT_EXCEEDED")
        self.checked_bytes(zip_bytes(),".zip","--max-member-bytes","1",exit_code=3,code="LIMIT_EXCEEDED")
        self.checked_bytes(zip_bytes(),".zip","--max-archive-bytes","1",exit_code=3,code="LIMIT_EXCEEDED")
        self.checked_bytes(zip_bytes(),".zip","--max-expanded-bytes","1",exit_code=3,code="LIMIT_EXCEEDED")
        raw=zip_bytes({"x":b"0"*50000})
        self.checked_bytes(raw,".zip","--max-ratio","10",files={"x":b"0"*50000},exit_code=3,code="LIMIT_EXCEEDED")
        self.checked_bytes(gzip.compress(tar_bytes({"x":b"0"*50000})),".tgz","--max-ratio","10",files={"x":b"0"*50000},exit_code=3,code="LIMIT_EXCEEDED")

    def test_non_regular_input(self):
        a,m=self.write(zip_bytes(),".zip")
        self.report(self.folder,m,exit_code=3,code="IO_ERROR")
        if os.name!="nt":
            link=self.folder/"linked.zip";link.symlink_to(a)
            self.report(link,m,exit_code=3,code="IO_ERROR")

    def test_private_member_names_not_in_report(self):
        files={SYNTHETIC_PRIVATE:b"synthetic content"}
        a,m=self.write(zip_bytes(files),".zip",files=files)
        p=self.cli("check",a,"--manifest",m)
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertIn(b"PASS",p.stdout)
        q=self.cli("check",a,"--manifest",m,"--json")
        self.assertEqual(q.returncode,0,q.stderr)
        self.assertNotIn(SYNTHETIC_PRIVATE.encode(),p.stdout+p.stderr+q.stdout+q.stderr)
        self.assertNotIn(b"synthetic content",p.stdout+p.stderr+q.stdout+q.stderr)

    def test_cli_help_version_and_safe_argparse(self):
        self.assertEqual(self.cli("--help").returncode,0)
        p=self.cli("--version");self.assertEqual(p.returncode,0);self.assertIn(b"0.1.0",p.stdout)
        p=self.cli("check",SYNTHETIC_PRIVATE,"--bad",SYNTHETIC_PRIVATE)
        self.assertEqual(p.returncode,2)
        self.assertNotIn(SYNTHETIC_PRIVATE.encode(),p.stderr)

    def test_extra_windows_device_aliases(self):
        for name in ("CONIN$","CONOUT$.txt","CON .txt","dir/CLOCK$"):
            with self.subTest(name=name):
                self.checked_bytes(zip_bytes({name:b"x"}),".zip",files={},exit_code=1,code="UNSAFE_PATH")
                self.checked_bytes(tar_bytes({name:b"x"}),".tar",files={},exit_code=1,code="UNSAFE_PATH")

    def test_zip_detects_link_mode_even_with_dos_host_marker(self):
        zi=zipfile.ZipInfo("ambiguous")
        zi.create_system=0;zi.external_attr=(stat.S_IFLNK|0o777)<<16
        self.checked_bytes(zip_bytes({},extra=(zi,b"x")),".zip",files={},exit_code=1,code="UNSAFE_MEMBER_TYPE")

    def test_privileged_mode_refused(self):
        ti=tarfile.TarInfo("privileged");ti.mode=0o4755
        self.checked_bytes(tar_bytes({},special=ti),".tar",files={},exit_code=1,code="UNSAFE_MEMBER_TYPE")
        zi=zipfile.ZipInfo("privileged")
        zi.create_system=3;zi.external_attr=(stat.S_IFREG|0o2755)<<16
        self.checked_bytes(zip_bytes({},extra=(zi,b"x")),".zip",files={},exit_code=1,code="UNSAFE_MEMBER_TYPE")

    def test_zip_comments_can_contain_eocd_signature(self):
        out=io.BytesIO()
        with zipfile.ZipFile(out,"w") as zf:
            zf.writestr("x",b"x")
            zf.comment=b"prefixPK\x05\x06suffix"
        self.checked_bytes(out.getvalue(),".zip",files={"x":b"x"})

    def test_zip_deflate_size_lie_and_prefix_crc_are_rejected(self):
        raw=bytearray(zip_bytes({"x":b"abc"}))
        central=raw.index(b"PK\x01\x02")
        import zlib
        crc=zlib.crc32(b"a")
        struct.pack_into("<I",raw,14,crc);struct.pack_into("<I",raw,22,1)
        struct.pack_into("<I",raw,central+16,crc);struct.pack_into("<I",raw,central+24,1)
        self.checked_bytes(bytes(raw),".zip",files={"x":b"a"},exit_code=1,code="INVALID_ARCHIVE")

    def test_zip_hidden_local_gap_rejected(self):
        raw=bytearray(zip_bytes({"x":b"abc"}))
        central=raw.index(b"PK\x01\x02")
        raw[central:central]=b"x"
        end=raw.rfind(b"PK\x05\x06")
        struct.pack_into("<I",raw,end+16,central+1)
        self.checked_bytes(bytes(raw),".zip",files={"x":b"abc"},exit_code=1,code="INVALID_ARCHIVE")

    def test_zip_path_override_extra_refused(self):
        zi=zipfile.ZipInfo("ordinary")
        zi.extra=struct.pack("<HH",0x7075,2)+b"xx"
        self.checked_bytes(zip_bytes({},extra=(zi,b"x")),".zip",files={},exit_code=3,code="UNSUPPORTED_ARCHIVE")

    def test_tar_name_hidden_after_nul_refused(self):
        raw=bytearray(tar_bytes({"x":b"x"}))
        raw[2]=ord("y")
        raw[148:156]=b" "*8
        raw[148:156]=f"{sum(raw[:512]):06o}".encode()+b"\0 "
        self.checked_bytes(bytes(raw),".tar",files={"x":b"x"},exit_code=1,code="INVALID_ARCHIVE")

    def test_tar_single_end_block_and_concatenated_gzip_refused(self):
        raw=tar_bytes({"x":b"x"})
        self.checked_bytes(raw[:1536],".tar",files={"x":b"x"},exit_code=1,code="TRUNCATED_ARCHIVE")
        self.checked_bytes(gzip.compress(raw)+gzip.compress(raw),".tgz",files={"x":b"x"},exit_code=1,code="TRAILING_DATA")

    def test_malformed_private_path_not_echoed(self):
        a,m=self.write(zip_bytes({"../"+SYNTHETIC_PRIVATE:b"x"}),".zip",files={})
        p=self.cli("check",a,"--manifest",m,"--json")
        self.assertEqual(p.returncode,1)
        self.assertNotIn(SYNTHETIC_PRIVATE.encode(),p.stdout+p.stderr)

    def test_streaming_multiple_chunks_and_explicit_ratio_override(self):
        import random
        random_data=random.Random(8).randbytes(2*1024*1024+17)
        files={"nested/large.bin":random_data}
        for suffix,raw in ((".tar",tar_bytes(files)),(".zip",zip_bytes(files)),
                           (".zip",zip_bytes(files,compression=zipfile.ZIP_STORED))):
            with self.subTest(suffix=suffix):
                r=self.checked_bytes(raw,suffix,files=files)
                self.assertEqual(r["file_bytes_checked"],len(random_data))
        repeated={"big":b"a"*(3*1024*1024+17)}
        for suffix,raw in ((".zip",zip_bytes(repeated)),(".tgz",gzip.compress(tar_bytes(repeated)))):
            with self.subTest(suffix=suffix):
                r=self.checked_bytes(raw,suffix,"--max-ratio","2000",files=repeated)
                self.assertEqual(r["file_bytes_checked"],len(repeated["big"]))


if __name__=="__main__":
    unittest.main()

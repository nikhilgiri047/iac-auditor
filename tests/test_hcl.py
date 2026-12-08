"""HCL parser unit tests."""

from __future__ import annotations

import pytest

from iac_auditor.parsing import hcl, parse_files


def test_parses_blocks_labels_and_literals():
    body = hcl.parse(
        """
        resource "aws_s3_bucket" "logs" {
          bucket        = "my-bucket"
          force_destroy = true
          size          = 42
          ratio         = 0.5
          empty         = null
          list          = ["a", "b"]
          map           = { key = "value", other = 3 }
        }
        """
    )
    assert len(body.blocks) == 1
    block = body.blocks[0]
    assert block.type == "resource"
    assert block.labels == ["aws_s3_bucket", "logs"]
    assert block.address == "resource.aws_s3_bucket.logs"
    assert block.body.get("bucket") == "my-bucket"
    assert block.body.get("force_destroy") is True
    assert block.body.get("size") == 42
    assert block.body.get("ratio") == 0.5
    assert block.body.get("empty") is None
    assert list(block.body.get("list")) == ["a", "b"]
    assert block.body.get("map") == {"key": "value", "other": 3}


def test_comments_and_heredocs():
    body = hcl.parse(
        '''
        # line comment
        // another comment
        /* block
           comment */
        output "text" {
          value = <<-EOT
            hello ${var.name}
          EOT
        }
        '''
    )
    assert body.blocks[0].body.get("value").strip() == "hello ${var.name}"


def test_expression_is_preserved_verbatim():
    body = hcl.parse('resource "x" "y" {\n  ref = aws_s3_bucket.logs.arn\n}\n')
    value = body.blocks[0].body.get("ref")
    assert isinstance(value, hcl.Expr)
    assert value == "aws_s3_bucket.logs.arn"


def test_interpolation_marked_as_expression():
    body = hcl.parse('resource "x" "y" {\n  v = "prefix-${var.env}"\n}\n')
    assert isinstance(body.blocks[0].body.get("v"), hcl.Expr)


def test_unterminated_string_raises_with_line():
    with pytest.raises(hcl.HclError) as exc:
        hcl.parse('resource "x" "y" {\n  a = "unterminated\n}\n')
    assert exc.value.line == 2


def test_extract_references_skips_meta_scopes():
    refs = hcl.extract_references(
        'x = aws_s3_bucket.logs.id\ny = var.name\nz = local.thing\nd = data.aws_ami.ubuntu.id\nm = module.vpc.id'
    )
    assert refs == {"aws_s3_bucket.logs"}


def test_loader_normalizes_resource_blocks(sample_tf):
    project = parse_files([("main.tf", sample_tf)])
    ids = {r.id for r in project.resources}
    assert "aws_s3_bucket.uploads" in ids
    assert "aws_security_group.api" in ids
    assert project.diagnostics == []
    bucket = next(r for r in project.resources if r.id == "aws_s3_bucket.uploads")
    assert bucket.kind == "aws_s3_bucket"
    assert bucket.get("acl") == "public-read"


def test_nested_blocks_are_flattened_to_lists(sample_tf):
    project = parse_files([("main.tf", sample_tf)])
    group = next(r for r in project.resources if r.id == "aws_security_group.api")
    ingress = group.attributes["ingress"]
    assert isinstance(ingress, list) and len(ingress) == 2
    assert ingress[0]["from_port"] == 443

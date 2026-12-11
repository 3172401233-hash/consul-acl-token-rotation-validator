#!/usr/bin/env python3
"""Convenience entry point for the Consul ACL rotation validator."""

from consul_acl_token_rotation_validator.cli import main

if __name__ == "__main__":
    raise SystemExit(main())

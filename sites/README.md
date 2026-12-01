# Site pages

The Compose setup mounts this directory at `/etc/waf/sites`. Put one folder per
site here and reference it from your configuration:

```yaml
challenge:
  sites:
    shop:
      pages_dir: sites/shop/challenge
maintenance:
  enabled: true
  sites:
    shop:
      pages_dir: sites/shop/maintenance
```

A folder only needs the files it changes; a single `theme.css` is enough. See
[Multiple sites](../docs/multi-site.md).

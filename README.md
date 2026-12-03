# PipeWarden has moved

PipeWarden is now **Avimiot BuildFence**:
https://github.com/ai-avimiot/buildfence

We renamed the project because of a name conflict.

The firewall is the same. To upgrade, change your workflow to:

```yaml
- uses: ai-avimiot/buildfence/native-proxy/action@v4
```

Read [Migrating to v4](https://github.com/ai-avimiot/buildfence/blob/main/docs/migrating-to-v4.md) for the other names that changed.

PipeWarden releases and images are no longer published.

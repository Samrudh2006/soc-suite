"""Run the upstream offline CLI in a resource-limited child process."""
import resource


def main():
    resource.setrlimit(resource.RLIMIT_AS, (224 * 1024 * 1024,) * 2)
    resource.setrlimit(resource.RLIMIT_CPU, (5, 5))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (2 * 1024 * 1024,) * 2)
    from phishscope.cli import main as cli
    return cli(['scan', '-', '--format', 'json'])


if __name__ == '__main__':
    raise SystemExit(main())

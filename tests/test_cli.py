from lanternsweep.cli.main import COMMON_PORTS, _selected_ports, build_parser


def test_help_formats_appdata_path_and_authorization_notice():
    help_text = build_parser().format_help()

    assert "%APPDATA%\\NetSentinel" in help_text
    assert "Only scan networks you own or have permission to test." in help_text


def test_ports_flag_without_a_value_uses_common_ports():
    args = build_parser().parse_args(["--ports"])

    assert _selected_ports(args.ports) == COMMON_PORTS


def test_watch_interval_accepts_more_than_ping_timeout():
    args = build_parser().parse_args(["--watch", "300"])

    assert args.watch == 300

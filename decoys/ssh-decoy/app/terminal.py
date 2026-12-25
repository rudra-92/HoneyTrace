"""Simulated Linux terminal returning predefined outputs without OS execution.

No subprocess, os.system, or real filesystem calls are ever used here.
"""

from dataclasses import dataclass

from app.detector import ALLOWED_COMMANDS, SHELL_METACHARACTERS


@dataclass(frozen=True)
class CommandResult:
    """Result of evaluating one simulated terminal command."""

    output: str
    should_exit: bool = False
    is_allowed: bool = True


class SimulatedTerminal:
    """Stateless command simulator for an authenticated decoy SSH session."""

    HOSTNAME = "ubuntu-sim-01"

    def __init__(self, username: str) -> None:
        self.username = username or "guest"

    @property
    def welcome_banner(self) -> str:
        """Return a realistic but clearly simulated login banner."""
        return (
            f"Welcome to {self.HOSTNAME} (GNU/Linux 5.15.0-sim x86_64)\r\n"
            "Type 'help' to list available commands. Type 'exit' to disconnect.\r\n"
        )

    @property
    def prompt(self) -> str:
        """Return a simulated bash-style prompt."""
        return f"{self.username}@{self.HOSTNAME}:~$ "

    def execute(self, raw_line: str) -> CommandResult:
        """Return predefined output for supported commands; reject all others."""
        cleaned = raw_line.strip()
        if not cleaned:
            return CommandResult(output="", should_exit=False, is_allowed=True)

        if any(token in cleaned for token in SHELL_METACHARACTERS):
            base_token = cleaned.split()[0]
            return CommandResult(
                output=f"bash: {base_token}: command not found",
                should_exit=False,
                is_allowed=False,
            )

        command = cleaned.split()[0]
        if command not in ALLOWED_COMMANDS:
            return CommandResult(
                output=f"bash: {command}: command not found",
                should_exit=False,
                is_allowed=False,
            )

        if command == "whoami":
            return CommandResult(output=self.username)

        if command == "pwd":
            return CommandResult(output=f"/home/{self.username}")

        if command == "ls":
            return CommandResult(output="notes.txt  reports  status.log")

        if command == "uname":
            return CommandResult(
                output=f"Linux {self.HOSTNAME} 5.15.0-sim #1 SMP x86_64 GNU/Linux"
            )

        if command == "id":
            return CommandResult(
                output=(
                    f"uid=1001({self.username}) gid=1001({self.username}) "
                    f"groups=1001({self.username})"
                )
            )

        if command == "help":
            return CommandResult(
                output=(
                    "Available commands: whoami, pwd, ls, uname, id, help, exit"
                )
            )

        # command == "exit"
        return CommandResult(output="logout", should_exit=True)

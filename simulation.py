import time
import random
from rich.console import Console
from rich.panel import Panel
from mitigator import BruteForceMitigator
from threat_types import MitigationStatus

def main():
    console = Console()
    console.print(Panel.fit(
        "[bold cyan]Dynamic Brute-Force Login Detection & Mitigation Simulator[/bold cyan]\n"
        "Algorithm: [bold yellow]Sliding Window Log[/bold yellow]\n"
        "Mode: [bold green]Live Event Streaming (Randomized Actions)[/bold green]\n"
        "Config: Max Failures = [green]3[/green], Window = [green]10s[/green], Block Duration = [green]5s[/green]",
        title="Security Sandbox Simulator"
    ))

    # Initialize mitigator
    mitigator = BruteForceMitigator(max_failures=3, window_seconds=10.0, block_duration=5.0)

    # Simulation pools
    benign_ips = ["192.168.1.50", "192.168.1.51", "192.168.1.52"]
    attacker_ip = f"203.0.113.{random.randint(10, 99)}"
    benign_users = ["alice", "bob", "charlie", "david"]
    malicious_users = ["admin", "root", "guest", "administrator", "support"]

    start_real_time = time.time()

    console.print("[bold yellow]Starting live traffic stream...[/bold yellow]\n")

    # We will simulate 12 steps with random timings and actions
    for step in range(1, 13):
        # Determine step event type
        # 1-3: normal traffic
        # 4-6: attacker rapid burst
        # 7: try attacker block check
        # 8: benign user traffic
        # 9: sleep to let block expire
        # 10-12: attacker after-block check and reset
        
        delay = random.uniform(0.3, 0.8)
        
        if step == 9:
            delay = 6.0  # Force block expiration sleep
            console.print(f"[bold dim][Time +{time.time() - start_real_time:.1f}s] sleeping {delay}s for block self-healing...[/bold dim]")
            time.sleep(delay)
            continue

        time.sleep(delay)
        current_offset = time.time() - start_real_time

        # Select action
        if step in [1, 2, 3, 8]:
            # Benign login
            ip = random.choice(benign_ips)
            username = random.choice(benign_users)
            # Mostly success, rare failure
            is_success = random.random() > 0.15
        elif step in [4, 5, 6, 7]:
            # Attacker logins
            ip = attacker_ip
            username = random.choice(malicious_users)
            is_success = False
        else: # step >= 10
            # Post-block attempts
            ip = attacker_ip
            username = random.choice(malicious_users)
            # Step 12 is a success to show reset
            is_success = (step == 12)

        # Process the attempt
        response = mitigator.process_attempt(ip, username, is_success)

        # Output live message
        time_str = f"[cyan]+{current_offset:.1f}s[/cyan]"
        attempt_str = "[green]SUCCESS[/green]" if is_success else "[red]FAILURE[/red]"
        ip_str = f"[magenta]{ip}[/magenta]"
        user_str = f"[yellow]{username}[/yellow]"

        if response.status == MitigationStatus.ALLOWED:
            console.print(
                f"[{time_str}] {ip_str} ({user_str}) login {attempt_str} -> "
                f"[bold green]ALLOWED[/bold green] (Access granted, IP untracked/reset)"
            )
        elif response.status == MitigationStatus.DENIED:
            console.print(
                f"[{time_str}] {ip_str} ({user_str}) login {attempt_str} -> "
                f"[bold yellow]DENIED[/bold yellow] (Failure logged. Remaining attempts before block: {response.remaining_attempts})"
            )
        elif response.status == MitigationStatus.BLOCK_TRIGGERED:
            console.print(
                f"[{time_str}] {ip_str} ({user_str}) login {attempt_str} -> "
                f"[bold red]BLOCK_TRIGGERED[/bold red] (Active block active for {mitigator.block_duration}s!)"
            )
        elif response.status == MitigationStatus.REJECTED_ACTIVE_BLOCK:
            expires_in = response.blocked_until - time.time()
            console.print(
                f"[{time_str}] {ip_str} ({user_str}) login {attempt_str} -> "
                f"[bold red on black]REJECTED_ACTIVE_BLOCK[/bold red on black] (Blocked! Expiring in {expires_in:.1f}s)"
            )

    console.print("\n[bold green]Simulation stream complete.[/bold green]")

if __name__ == "__main__":
    main()

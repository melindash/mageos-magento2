<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Test\Unit\Console\Command;

use Magento\EncryptionKey\Console\Command\ReadinessCheckCommand;
use Magento\EncryptionKey\Model\Readiness\CheckResult;
use Magento\EncryptionKey\Model\Readiness\InspectorInterface;
use Magento\EncryptionKey\Model\Readiness\InspectorList;
use Magento\Framework\Console\Cli;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Console\Tester\CommandTester;

class ReadinessCheckCommandTest extends TestCase
{
    public function testTableListsEveryResult(): void
    {
        $tester = $this->createTester(
            ['keys' => $this->inspector(new CheckResult('Keys', CheckResult::STATUS_PASS, 'Fine.'))],
            ['admin_user.password' => $this->inspector(new CheckResult('Hashes', CheckResult::STATUS_WARN, 'Old.'))]
        );

        $this->assertSame(Cli::RETURN_SUCCESS, $tester->execute([]));
        $display = $tester->getDisplay();
        $this->assertMatchesRegularExpression('/PASS\s+\|\s+Keys\s+\|\s+Fine\./', $display);
        $this->assertMatchesRegularExpression('/WARN\s+\|\s+Hashes\s+\|\s+Old\./', $display);
        $this->assertStringContainsString('2 check(s), 1 warning(s).', $display);
    }

    public function testFailOnWarn(): void
    {
        $warning = ['tls' => $this->inspector(new CheckResult('TLS', CheckResult::STATUS_WARN, 'Old.'))];

        $this->assertSame(Cli::RETURN_FAILURE, $this->createTester($warning, [])->execute(['--fail-on-warn' => true]));
        $this->assertSame(Cli::RETURN_SUCCESS, $this->createTester($warning, [])->execute([]));
        $this->assertSame(
            Cli::RETURN_SUCCESS,
            $this->createTester(
                ['keys' => $this->inspector(new CheckResult('Keys', CheckResult::STATUS_INFO, 'Note.'))],
                []
            )->execute(['--fail-on-warn' => true])
        );
    }

    public function testSkippedScansAreListedAndNotRun(): void
    {
        $dataInspector = $this->createMock(InspectorInterface::class);
        $dataInspector->expects($this->never())->method('inspect');
        $tester = $this->createTester(
            ['keys' => $this->inspector(new CheckResult('Keys', CheckResult::STATUS_PASS, 'Fine.'))],
            ['admin_user.password' => $dataInspector, 'oauth_token.secret' => $dataInspector]
        );

        $this->assertSame(Cli::RETURN_SUCCESS, $tester->execute(['--skip-data' => true, '--format' => 'json']));
        $results = json_decode($tester->getDisplay(), true);
        $this->assertCount(2, $results);
        $this->assertSame('info', $results[1]['status']);
        $this->assertStringContainsString('2 database scan(s) skipped', $results[1]['detail']);
        $this->assertStringContainsString('admin_user.password, oauth_token.secret', $results[1]['detail']);
    }

    public function testFailingInspectorBecomesWarningAndOthersStillReport(): void
    {
        $failing = $this->createStub(InspectorInterface::class);
        $failing->method('inspect')->willThrowException(new \RuntimeException('SQLSTATE[HY000]: gone away'));
        $tester = $this->createTester(
            [],
            [
                'oauth_token.secret' => $failing,
                'admin_user.password' => $this->inspector(new CheckResult('Hashes', CheckResult::STATUS_PASS, 'Fine.')),
            ]
        );

        $this->assertSame(Cli::RETURN_FAILURE, $tester->execute(['--format' => 'json', '--fail-on-warn' => true]));
        $results = json_decode($tester->getDisplay(), true);
        $this->assertSame(
            [
                'area' => 'oauth_token.secret',
                'status' => 'warn',
                'detail' => 'Check failed, result unknown: RuntimeException: SQLSTATE[HY000]: gone away',
            ],
            $results[0]
        );
        $this->assertSame('pass', $results[1]['status']);
    }

    public function testTableOutputIsEscaped(): void
    {
        $tester = $this->createTester(
            ['jwt' => $this->inspector(
                new CheckResult('JWT', CheckResult::STATUS_INFO, "<error>bad</error> \e[31mred\x07 is unknown.")
            )],
            []
        );

        $tester->execute([], ['decorated' => true]);
        $display = $tester->getDisplay();

        $this->assertStringContainsString('<error>bad</error>', $display);
        $this->assertStringNotContainsString("\e[31mred", $display);
        $this->assertStringNotContainsString("\x07", $display);
    }

    public function testJsonKeepsDetailVerbatim(): void
    {
        $tester = $this->createTester(
            ['jwt' => $this->inspector(new CheckResult('JWT', CheckResult::STATUS_INFO, "<error>x</error> \xB1"))],
            []
        );

        $tester->execute(['--format' => 'json']);

        $this->assertSame(
            [['area' => 'JWT', 'status' => 'info', 'detail' => "<error>x</error> \u{FFFD}"]],
            json_decode($tester->getDisplay(), true)
        );
    }

    public function testUnknownFormatIsRejected(): void
    {
        $inspector = $this->createMock(InspectorInterface::class);
        $inspector->expects($this->never())->method('inspect');
        $tester = $this->createTester(['keys' => $inspector], []);

        $this->assertSame(Cli::RETURN_FAILURE, $tester->execute(['--format' => 'xml']));
        $this->assertStringContainsString('--format must be table or json.', $tester->getDisplay());
    }

    /**
     * @param InspectorInterface[] $inspectors
     * @param InspectorInterface[] $dataInspectors
     * @return CommandTester
     */
    private function createTester(array $inspectors, array $dataInspectors): CommandTester
    {
        return new CommandTester(new ReadinessCheckCommand(new InspectorList($inspectors, $dataInspectors)));
    }

    /**
     * @param CheckResult $result
     * @return InspectorInterface
     */
    private function inspector(CheckResult $result): InspectorInterface
    {
        $inspector = $this->createStub(InspectorInterface::class);
        $inspector->method('inspect')->willReturn([$result]);

        return $inspector;
    }
}

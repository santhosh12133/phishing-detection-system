import unittest

from text_analysis import analyze_text


class TextAnalysisTests(unittest.TestCase):
    def test_neutral_text_has_low_risk_and_no_findings(self):
        result = analyze_text('The office will be closed on Friday for maintenance.')

        self.assertEqual(result['score'], 0)
        self.assertEqual(result['label'], 'Low risk')
        self.assertEqual(result['findings'], [])

    def test_phishing_signals_are_reported_and_bounded(self):
        result = analyze_text(
            'Urgent: verify your password immediately or your account will be suspended. '
            'Visit http://bit.ly/secure to update your credit card.'
        )

        self.assertEqual(result['score'], 100)
        self.assertEqual(result['label'], 'High risk')
        self.assertEqual(
            {finding['name'] for finding in result['findings']},
            {'credential_request', 'urgency', 'account_threat', 'payment_request', 'suspicious_link'},
        )

    def test_single_detected_signal_is_not_labeled_low_risk(self):
        examples = (
            'Urgent: please review this message.',
            'Your account is blocked.',
            'Please send us your password.',
            'Visit http://bit.ly/account to continue.',
        )

        for message in examples:
            with self.subTest(message=message):
                result = analyze_text(message)

                self.assertGreater(result['score'], 0)
                self.assertEqual(result['label'], 'Elevated risk')
                self.assertEqual(result['level'], 'elevated')

    def test_direct_threat_is_high_risk_while_greeting_stays_low(self):
        threats = (
            'I will kill you for this.',
            "I'm going to hurt you.",
            "I'll attack them.",
            'We are going to beat him up.',
        )
        harmless_or_negated = (
            'hi',
            'The script will kill the process if it hangs.',
            'I will not kill you.',
            "I don't want to hurt you.",
        )

        for message in threats:
            with self.subTest(message=message):
                result = analyze_text(message)
                self.assertEqual(result['label'], 'High risk')
                self.assertEqual(result['level'], 'high')
                self.assertIn('threatening_language', {finding['name'] for finding in result['findings']})

        for message in harmless_or_negated:
            with self.subTest(message=message):
                result = analyze_text(message)
                self.assertEqual(result['label'], 'Low risk')
                self.assertEqual(result['findings'], [])


    def test_ordinary_website_and_email_wording_is_not_flagged(self):
        for message in (
            'Please confirm the meeting time.',
            'Welcome back. Enter your password to sign in. Forgot password?',
            'Sign in | Create account | Help',
            'Your subscription renews on 5 May.',
            'I will hurt your feelings if you skip lunch.',
        ):
            with self.subTest(message=message):
                self.assertEqual(analyze_text(message)['level'], 'low')

    def test_combined_phishing_signals_are_high_risk(self):
        result = analyze_text('Your account is blocked. Sign in to restore access.')
        self.assertEqual(result['level'], 'high')

    def test_threats_against_named_people_are_detected(self):
        for message in ('We will hurt your family.', "I'm going to attack your coworker if you report this."):
            with self.subTest(message=message):
                self.assertIn('threatening_language', {f['name'] for f in analyze_text(message)['findings']})

    def test_punycode_link_in_any_label_is_flagged(self):
        result = analyze_text('Log in at http://www.xn--pple-43d.com/login')
        self.assertIn('suspicious_link', {f['name'] for f in result['findings']})


if __name__ == '__main__':
    unittest.main()
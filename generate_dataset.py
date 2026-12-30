
from pathlib import Path

PHISHING_DIR = Path("dataset/phishing")
LEGITIMATE_DIR = Path("dataset/legitimate")

PHISHING_DIR.mkdir(parents=True, exist_ok=True)
LEGITIMATE_DIR.mkdir(parents=True, exist_ok=True)


def create_email(sender, reply_to, subject, auth, body):
    return f"""From: {sender}
Reply-To: {reply_to}
To: user@example.com
Subject: {subject}
Authentication-Results: mx.example.net; {auth}
MIME-Version: 1.0
Content-Type: text/plain; charset="UTF-8"

{body}
"""


phishing_samples = [
    (
        '"Cloud Storage Notification" <sharing@cloud-files.example.net>',
        "access-help@example.org",
        "A File Has Been Shared With You",
        "spf=pass; dkim=pass; dmarc=pass",
        """A confidential document has been shared with you.

You must verify your account and enter your login credentials
before accessing the document.

Complete the verification process immediately:
https://cloud-files.example.net/shared/document"""
    ),
    (
        '"IT Helpdesk" <support@it-help.example.net>',
        "helpdesk-recovery@example.org",
        "Your Mailbox Requires Verification",
        "spf=fail; dkim=none; dmarc=fail",
        """Your mailbox storage is almost full.

Verify your password and security code to prevent account
restriction.

Continue here:
http://192.0.2.12/mailbox"""
    ),
    (
        '"Delivery Notification" <tracking@parcel-alert.example.net>',
        "delivery-help@example.org",
        "Delivery Address Confirmation Required",
        "spf=pass; dkim=pass; dmarc=pass",
        """Your parcel delivery could not be completed.

Confirm your address and payment details to arrange another
delivery attempt.

Update delivery information:
https://parcel-alert.example.net/confirm"""
    ),
    (
        '"HR Department" <hr@company-notice.example.net>',
        "hr-documents@example.org",
        "Review Your Updated Employment Document",
        "spf=fail; dkim=fail; dmarc=fail",
        """An updated employment document is waiting for your review.

Sign in and provide your login credentials to access the file.

Open document:
http://192.0.2.13/hr-document"""
    ),
    (
        '"Tax Refund Office" <refund@tax-notice.example.net>',
        "refund-support@example.org",
        "Tax Refund: Confirm Your Bank Details",
        "spf=pass; dkim=pass; dmarc=pass",
        """You may be eligible for a tax refund.

Submit your bank account and credit card information to
receive the payment.

Review your refund:
https://tax-notice.example.net/refund"""
    ),
    (
        '"Security Notification" <notice@account-protection.example.net>',
        "recovery@example.org",
        "New Device Login Notification",
        "spf=fail; dkim=none; dmarc=fail",
        """A new device accessed your account.

If this was not you, confirm your current password and
security code immediately.

Review activity:
http://192.0.2.14/security"""
    ),
    (
        '"Online Meeting Service" <meeting@video-access.example.net>',
        "meeting-support@example.org",
        "Meeting Recording Available",
        "spf=pass; dkim=pass; dmarc=pass",
        """Your meeting recording is ready.

Sign in using your account credentials to access the recording.

Watch recording:
https://video-access.example.net/recording"""
    ),
    (
        '"Bank Payment Alert" <notice@payment-alert.example.net>',
        "bank-help@example.org",
        "Payment Confirmation Required",
        "spf=fail; dkim=none; dmarc=fail",
        """A payment is waiting for confirmation.

Confirm your bank account and credit card details immediately
to avoid transaction cancellation.

Review payment:
http://192.0.2.15/payment"""
    ),
    (
        '"Recruitment Team" <jobs@career-portal.example.net>',
        "recruitment-help@example.org",
        "Your Job Application Requires Action",
        "spf=pass; dkim=pass; dmarc=pass",
        """Your job application is incomplete.

Sign in and confirm your identity to continue the recruitment
process.

Continue application:
https://career-portal.example.net/application"""
    ),
    (
        '"Software License Team" <license@software-check.example.net>',
        "license-help@example.org",
        "Software License Expiring",
        "spf=fail; dkim=fail; dmarc=fail",
        """Your software license is about to expire.

Verify your account and payment details to renew the license.

Renew license:
http://192.0.2.16/license"""
    ),
    (
        '"Document Review Service" <review@document-check.example.net>',
        "review-help@example.org",
        "Document Review Pending",
        "spf=pass; dkim=pass; dmarc=pass",
        """A document requires your approval.

Enter your login credentials to view and approve the document.

Review document:
https://document-check.example.net/review"""
    ),
    (
        '"Customer Support" <support@service-notice.example.net>',
        "customer-help@example.org",
        "Customer Account Review",
        "spf=fail; dkim=none; dmarc=fail",
        """Your account requires a security review.

Confirm your password and personal information immediately.

Complete review:
http://192.0.2.17/account"""
    ),
    (
        '"Subscription Billing" <billing@subscription-alert.example.net>',
        "billing-help@example.org",
        "Subscription Payment Unsuccessful",
        "spf=pass; dkim=pass; dmarc=pass",
        """Your latest subscription payment was unsuccessful.

Update your billing information and credit card details
to avoid interruption of service.

Update payment:
https://subscription-alert.example.net/billing"""
    ),
    (
        '"Account Recovery Service" <recovery@identity-check.example.net>',
        "identity-help@example.org",
        "Account Recovery Request",
        "spf=pass; dkim=pass; dmarc=pass",
        """A recovery request was submitted for your account.

Confirm your password and security code to complete
the recovery process.

Continue recovery:
https://identity-check.example.net/recovery"""
    ),
]


legitimate_samples = [
    (
        '"University Administration" <office@university.example.edu>',
        "office@university.example.edu",
        "University Office Opening Hours",
        "spf=pass; dkim=pass; dmarc=pass",
        "The university office will operate from 9:00 to 17:00 on weekdays."
    ),
    (
        '"Course Lecturer" <lecturer@university.example.edu>',
        "lecturer@university.example.edu",
        "Lecture Schedule for Next Week",
        "spf=pass; dkim=pass; dmarc=pass",
        "The lecture schedule for next week is available on the student portal."
    ),
    (
        '"Library Services" <library@university.example.edu>',
        "library@university.example.edu",
        "Library Book Return Reminder",
        "spf=pass; dkim=pass; dmarc=pass",
        "This is a reminder that your borrowed library book is due next Monday."
    ),
    (
        '"Student Support" <students@university.example.edu>',
        "students@university.example.edu",
        "Student Support Office Information",
        "spf=pass; dkim=pass; dmarc=pass",
        "The student support office is available for questions about university services."
    ),
    (
        '"Project Team" <team@company.example.com>',
        "team@company.example.com",
        "Weekly Project Meeting",
        "spf=pass; dkim=pass; dmarc=pass",
        "Our weekly project meeting will take place on Wednesday afternoon."
    ),
    (
        '"Human Resources" <hr@company.example.com>',
        "hr@company.example.com",
        "Annual Leave Policy Update",
        "spf=pass; dkim=pass; dmarc=pass",
        "The annual leave policy document has been updated for employees."
    ),
    (
        '"IT Support" <it@company.example.com>',
        "it@company.example.com",
        "Scheduled System Maintenance",
        "spf=pass; dkim=pass; dmarc=pass",
        "The internal system will be unavailable during scheduled maintenance."
    ),
    (
        '"Finance Department" <finance@company.example.com>',
        "finance@company.example.com",
        "Monthly Expense Report",
        "spf=pass; dkim=pass; dmarc=pass",
        "Please submit your monthly expense report through the company portal."
    ),
    (
        '"Meeting Organizer" <organizer@company.example.com>',
        "organizer@company.example.com",
        "Meeting Room Reservation",
        "spf=pass; dkim=pass; dmarc=pass",
        "The conference room has been reserved for the team meeting."
    ),
    (
        '"Customer Service" <service@shop.example.com>',
        "service@shop.example.com",
        "Your Order Has Been Dispatched",
        "spf=pass; dkim=pass; dmarc=pass",
        "Your order has been dispatched. You can check its delivery progress on our website."
    ),
    (
        '"Bank Customer Service" <service@bank.example.com>',
        "service@bank.example.com",
        "Monthly Account Statement Available",
        "spf=pass; dkim=pass; dmarc=pass",
        "Your monthly account statement is available through your usual online banking service."
    ),
    (
        '"Travel Office" <travel@company.example.com>',
        "travel@company.example.com",
        "Travel Booking Confirmation",
        "spf=pass; dkim=pass; dmarc=pass",
        "Your business trip booking has been confirmed. The itinerary is attached to your booking record."
    ),
    (
        '"Event Organizer" <events@community.example.org>',
        "events@community.example.org",
        "Community Event Announcement",
        "spf=pass; dkim=pass; dmarc=pass",
        "The community event will take place at the local hall this Saturday."
    ),
    (
        '"Research Team" <research@university.example.edu>',
        "research@university.example.edu",
        "Research Project Progress Update",
        "spf=pass; dkim=pass; dmarc=pass",
        "The research team completed the first phase of the project."
    ),
    (
        '"IT Department" <it@university.example.edu>',
        "it@university.example.edu",
        "Password Change Confirmation",
        "spf=pass; dkim=pass; dmarc=pass",
        "Your university account password was successfully changed following your request."
    ),
    (
        '"Training Coordinator" <training@company.example.com>',
        "training@company.example.com",
        "Cybersecurity Training Session",
        "spf=pass; dkim=pass; dmarc=pass",
        "The next cybersecurity awareness training session is scheduled for Friday."
    ),
    (
        '"Accounting Team" <accounts@company.example.com>',
        "accounts@company.example.com",
        "Invoice Received",
        "spf=pass; dkim=pass; dmarc=pass",
        "We have received your invoice and will process it according to the normal payment schedule."
    ),
    (
        '"Webinar Organizer" <webinar@events.example.org>',
        "webinar@events.example.org",
        "Webinar Registration Confirmation",
        "spf=pass; dkim=pass; dmarc=pass",
        "Your registration for the upcoming webinar has been confirmed."
    ),
    (
        '"Facilities Team" <facilities@company.example.com>',
        "facilities@company.example.com",
        "Office Building Access Update",
        "spf=pass; dkim=pass; dmarc=pass",
        "The office building entrance will be temporarily relocated during renovation work."
    ),
    (
        '"Project Manager" <manager@company.example.com>',
        "manager@company.example.com",
        "Project Deadline Reminder",
        "spf=pass; dkim=pass; dmarc=pass",
        "Please remember that the project report is due at the end of this month."
    ),
    (
        '"Library Notification" <notice@library.example.edu>',
        "notice@library.example.edu",
        "New Library Resources Available",
        "spf=pass; dkim=pass; dmarc=pass",
        "Several new academic books and research resources are now available in the library."
    ),
    (
        '"Support Team" <support@software.example.com>',
        "support@software.example.com",
        "Software Update Information",
        "spf=pass; dkim=pass; dmarc=pass",
        "A new software version is available. You can review the release notes on our website."
    ),
    (
        '"Volunteer Coordinator" <volunteer@community.example.org>',
        "volunteer@community.example.org",
        "Volunteer Schedule",
        "spf=pass; dkim=pass; dmarc=pass",
        "The volunteer schedule for next month is available to all registered participants."
    ),
    (
        '"Admissions Office" <admissions@university.example.edu>',
        "admissions@university.example.edu",
        "Application Status Information",
        "spf=pass; dkim=pass; dmarc=pass",
        "Your university application status has been updated in the admissions portal."
    ),
    (
        '"Team Administrator" <admin@company.example.com>',
        "admin@company.example.com",
        "Office Holiday Schedule",
        "spf=pass; dkim=pass; dmarc=pass",
        "The office holiday schedule for the coming year is available on the employee portal."
    ),
]


def write_samples(samples, directory, prefix, start_number):
    created = 0

    for index, sample in enumerate(samples, start=start_number):
        filename = directory / f"{prefix}_{index:02d}.eml"

        # Never overwrite an existing email.
        if filename.exists():
            print(f"Skipped existing file: {filename}")
            continue

        content = create_email(*sample)
        filename.write_text(content, encoding="utf-8")
        created += 1

    return created


phishing_created = write_samples(
    phishing_samples, PHISHING_DIR, "phishing", 12
)

legitimate_created = write_samples(
    legitimate_samples, LEGITIMATE_DIR, "legitimate", 1
)

print("\nDataset generation completed.")
print(f"New phishing emails: {phishing_created}")
print(f"New legitimate emails: {legitimate_created}")
print("Existing files were preserved.")

import React, { useState } from 'react';
import { MessageSquare, Phone, Mail, FileText, Send, User, ChevronDown, ChevronUp } from 'lucide-react';

const Support = () => {
  const [activeChat, setActiveChat] = useState(false);
  const [message, setMessage] = useState('');
  const [chatMessages, setChatMessages] = useState<Array<{text: string, sender: 'user' | 'agent'}>>([]);
  const [expandedFaq, setExpandedFaq] = useState<number | null>(null);

  const supportOptions = [
    {
      icon: MessageSquare,
      title: 'Live Chat',
      description: '24/7 instant support via chat',
      action: 'Start Chat',
      onClick: () => setActiveChat(true)
    },
    {
      icon: Phone,
      title: 'Phone Support',
      description: 'Speak with a security expert',
      action: 'Call Now',
      onClick: () => window.alert('Calling support: +1-888-SECURITY')
    },
    {
      icon: Mail,
      title: 'Email Support',
      description: 'Send us your queries',
      action: 'Send Email',
      onClick: () => window.location.href = 'mailto:support@supplyvantage-xdr.com'
    },
    {
      icon: FileText,
      title: 'Documentation',
      description: 'Browse our knowledge base',
      action: 'View Docs',
      onClick: () => window.alert('Opening documentation...')
    }
  ];

  const faqs = [
    {
      question: 'How do I configure my security settings?',
      answer: 'Navigate to Settings > Security in your dashboard. Here you can configure firewall rules, threat detection sensitivity, and notification preferences.'
    },
    {
      question: 'What should I do if I detect a threat?',
      answer: 'First, isolate the affected system. Then, use our incident response tool to analyze the threat. Contact our security team immediately for critical incidents.'
    },
    {
      question: 'How can I update my subscription?',
      answer: 'Go to Account > Subscription to view and modify your current plan. You can upgrade, downgrade, or cancel your subscription at any time.'
    }
  ];

  const handleSendMessage = (e: React.FormEvent) => {
    e.preventDefault();
    if (!message.trim()) return;

    setChatMessages([...chatMessages, { text: message, sender: 'user' }]);
    setMessage('');

    // Simulate agent response
    setTimeout(() => {
      setChatMessages(prev => [...prev, {
        text: "Thank you for contacting support. An agent will be with you shortly.",
        sender: 'agent'
      }]);
    }, 1000);
  };

  return (
    <div className="space-y-6">
      <div className="flex justify-between items-center">
        <div>
           <h1 className="text-2xl font-bold text-ui-text-main">Support Center</h1>
           <p className="text-ui-text-muted mt-1">Get help and documentation</p>
        </div>
      </div>
      
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {supportOptions.map((option, index) => (
          <div key={index} className="bg-ui-card p-6 rounded-lg shadow-sm border border-ui-border hover:shadow-md transition-shadow">
            <div className="flex items-start space-x-4 mb-4">
              <div className="p-2 bg-brand-primary/10 rounded-lg">
                <option.icon className="w-6 h-6 text-brand-primary" />
              </div>
              <div>
                <h3 className="font-semibold text-lg text-ui-text-main">{option.title}</h3>
                <p className="text-ui-text-muted text-sm mt-1">{option.description}</p>
              </div>
            </div>
            <button 
              onClick={option.onClick}
              className="w-full py-2 px-4 bg-ui-card border border-ui-border text-ui-text-main font-medium rounded-md hover:bg-ui-bg dark:hover:bg-gray-800 transition-colors shadow-sm"
            >
              {option.action}
            </button>
          </div>
        ))}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* FAQ Section */}
        <div className="bg-ui-card rounded-lg shadow-sm border border-ui-border p-6">
          <h2 className="text-lg font-semibold text-ui-text-main mb-4">Frequently Asked Questions</h2>
          <div className="space-y-4">
            {faqs.map((faq, index) => (
              <div key={index} className="border border-ui-border rounded-lg overflow-hidden">
                <button
                  onClick={() => setExpandedFaq(expandedFaq === index ? null : index)}
                  className="w-full flex justify-between items-center p-4 bg-ui-bg hover:bg-gray-100 dark:hover:bg-gray-800 transition-colors text-left"
                >
                  <span className="font-medium text-ui-text-main">{faq.question}</span>
                  {expandedFaq === index ? <ChevronUp className="w-4 h-4 text-ui-text-muted" /> : <ChevronDown className="w-4 h-4 text-ui-text-muted" />}
                </button>
                {expandedFaq === index && (
                  <div className="p-4 bg-ui-card border-t border-ui-border text-ui-text-muted text-sm">
                    {faq.answer}
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>

        {/* Live Chat */}
        {activeChat ? (
          <div className="bg-ui-card rounded-lg shadow-sm border border-ui-border flex flex-col h-[500px]">
            <div className="p-4 border-b border-ui-border bg-brand-primary text-white rounded-t-lg flex justify-between items-center">
              <h3 className="font-semibold flex items-center">
                <MessageSquare className="w-4 h-4 mr-2" /> Live Chat
              </h3>
              <button onClick={() => setActiveChat(false)} className="text-white/80 hover:text-white text-sm">Close</button>
            </div>
            
            <div className="flex-1 p-4 overflow-y-auto space-y-4 bg-ui-bg">
              <div className="flex justify-start">
                <div className="bg-ui-card border border-ui-border rounded-lg p-3 max-w-[80%] shadow-sm">
                  <p className="text-sm text-ui-text-main">Hello! How can we help you today?</p>
                  <span className="text-xs text-ui-text-muted mt-1 block">Agent • Just now</span>
                </div>
              </div>
              {chatMessages.map((msg, idx) => (
                <div key={idx} className={`flex ${msg.sender === 'user' ? 'justify-end' : 'justify-start'}`}>
                  <div className={`rounded-lg p-3 max-w-[80%] shadow-sm ${
                    msg.sender === 'user' 
                      ? 'bg-brand-primary text-white' 
                      : 'bg-ui-card border border-ui-border text-ui-text-main'
                  }`}>
                    <p className="text-sm">{msg.text}</p>
                  </div>
                </div>
              ))}
            </div>

            <div className="p-4 border-t border-ui-border bg-ui-card rounded-b-lg">
              <form onSubmit={handleSendMessage} className="flex gap-2">
                <input
                  type="text"
                  value={message}
                  onChange={(e) => setMessage(e.target.value)}
                  placeholder="Type your message..."
                  className="flex-1 snyk-input"
                />
                <button type="submit" className="bg-brand-primary text-white p-2 rounded-md hover:bg-brand-primary/90">
                  <Send className="w-5 h-5" />
                </button>
              </form>
            </div>
          </div>
        ) : (
          <div className="bg-ui-bg rounded-lg border border-dashed border-ui-border p-8 flex flex-col items-center justify-center text-center h-full">
            <MessageSquare className="w-12 h-12 text-gray-300 dark:text-gray-600 mb-4" />
            <h3 className="text-lg font-medium text-ui-text-main">Need help?</h3>
            <p className="text-ui-text-muted mb-6 max-w-sm">Start a chat with our support team or browse the documentation.</p>
            <button onClick={() => setActiveChat(true)} className="snyk-button">Start Live Chat</button>
          </div>
        )}
      </div>
    </div>
  );
};

export default Support;

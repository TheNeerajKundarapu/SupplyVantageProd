import React from 'react';

interface CustomDashboardPanelProps {
  title: string;
  children?: React.ReactNode;
}

const CustomDashboardPanel = ({ title, children }: CustomDashboardPanelProps) => {
  return (
    <div className="bg-gray-800 p-6 rounded-lg border border-gray-700 h-full">
      <h2 className="text-xl font-bold mb-4">{title}</h2>
      <div className="min-h-[200px] flex items-center justify-center">
        {children || (
          <p className="text-gray-400">Add your custom content here</p>
        )}
      </div>
    </div>
  );
};

export default CustomDashboardPanel;